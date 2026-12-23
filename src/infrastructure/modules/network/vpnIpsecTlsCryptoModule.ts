import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_NETWORK_VPN_PROFILES,
  buildNetworkSectionEvidence,
  checkNetworkDeviceScopeMatch,
  parseAndValidateNetworkOfflineBundle,
  type NetworkBundleScopeMetadata,
  type NetworkDeviceMetadata,
} from './bundleSchema.ts';

export const NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID = 'net_vpn_ipsec_tls_crypto';
export const NET_VPN_CRYPTO_EVIDENCE_ID = 'net_vpn_crypto_profiles';

export type VpnIkeVersion = 'ikev1' | 'ikev2' | 'ikev1_and_ikev2' | 'unknown';
export type VpnAuthMethod = 'certificate' | 'pre_shared_auth' | 'eap' | 'hybrid' | 'unknown';

export interface NormalizedIpsecProfile {
  readonly name: string;
  readonly enabled: boolean;
  readonly ikeVersion: VpnIkeVersion;
  readonly aggressiveModeEnabled: boolean | null;
  readonly phase1Encryption: readonly string[];
  readonly phase1Integrity: readonly string[];
  readonly phase1DhGroups: readonly number[];
  readonly phase2Encryption: readonly string[];
  readonly phase2Integrity: readonly string[];
  readonly pfsEnabled: boolean | null;
  readonly pfsDhGroup: number | null;
  readonly authMethod: VpnAuthMethod;
  readonly dpdEnabled: boolean | null;
}

export interface NormalizedSslVpnPortal {
  readonly name: string;
  readonly enabled: boolean;
  readonly minTlsVersion: string | null;
  readonly enabledTlsVersions: readonly string[];
  readonly weakCiphers: readonly string[];
  readonly mfaEnforced: boolean | null;
  readonly splitTunnelingEnabled: boolean | null;
}

export interface NormalizedVpnCryptoEvidence {
  readonly status: string;
  readonly ipsecEnabled: boolean | null;
  readonly sslVpnEnabled: boolean | null;
  readonly ipsecProfiles: readonly NormalizedIpsecProfile[] | null;
  readonly sslVpnPortals: readonly NormalizedSslVpnPortal[] | null;
  readonly runtimeNegotiationVerified: boolean | null;
  readonly profilesTruncated: boolean;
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

function asStrList(v: unknown, maxItems = 32, maxLen = 64): string[] {
  if (!Array.isArray(v)) return [];
  return v
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .slice(0, maxItems)
    .map((item) => item.trim().slice(0, maxLen));
}

function asIntList(v: unknown, maxItems = 16): number[] {
  if (!Array.isArray(v)) return [];
  return v
    .filter((item): item is number => typeof item === 'number' && Number.isFinite(item) && item > 0)
    .slice(0, maxItems)
    .map((n) => Math.trunc(n));
}

function normalizeIkeVersion(raw: unknown): VpnIkeVersion {
  if (typeof raw !== 'string') return 'unknown';
  const v = raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (v === 'ikev2' || v === 'v2' || v === '2') return 'ikev2';
  if (v === 'ikev1' || v === 'v1' || v === '1') return 'ikev1';
  if (v === 'ikev1_and_ikev2' || v === 'both' || v === 'auto' || v === 'ikev2_preferred') {
    return 'ikev1_and_ikev2';
  }
  return 'unknown';
}

function normalizeAuthMethod(raw: unknown): VpnAuthMethod {
  if (typeof raw !== 'string') return 'unknown';
  const v = raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (v === 'certificate' || v === 'cert' || v === 'pki' || v === 'x509' || v === 'rsa_sig' || v === 'ecdsa_sig') {
    return 'certificate';
  }
  if (v === 'pre_shared_auth' || v === 'pre_shared' || v === 'preshared' || v === 'shared_auth') {
    return 'pre_shared_auth';
  }
  if (v === 'eap' || v === 'eap_tls' || v === 'eap_mschapv2') return 'eap';
  if (v === 'hybrid') return 'hybrid';
  return 'unknown';
}

function classifyEncryptionAlgo(raw: string): 'strong' | 'weak' | 'unknown' {
  const a = raw.trim().toLowerCase().replace(/[\s_]+/g, '-');
  if (
    a === 'null' ||
    a === 'none' ||
    a === 'des' ||
    a.startsWith('des-') ||
    a.includes('3des') ||
    a.includes('triple-des') ||
    a.includes('rc4') ||
    a.includes('blowfish') ||
    a.includes('cast')
  ) {
    return 'weak';
  }
  if (
    a.includes('aes-256-gcm') ||
    a.includes('aes-128-gcm') ||
    a.includes('aes256-gcm') ||
    a.includes('aes128-gcm') ||
    a.includes('aes-256-cbc') ||
    a.includes('aes-128-cbc') ||
    a.includes('aes256') ||
    a.includes('aes128') ||
    a.includes('aes-192') ||
    a.includes('chacha20')
  ) {
    return 'strong';
  }
  return 'unknown';
}

function classifyIntegrityAlgo(raw: string): 'strong' | 'legacy_sha1' | 'weak' | 'unknown' {
  const a = raw.trim().toLowerCase().replace(/[\s_]+/g, '-');
  if (a === 'none' || a === 'null' || a.includes('md5')) return 'weak';
  if (a === 'sha1' || a === 'sha-1' || a === 'hmac-sha1' || a === 'sha') return 'legacy_sha1';
  if (
    a.includes('sha256') ||
    a.includes('sha-256') ||
    a.includes('sha384') ||
    a.includes('sha-384') ||
    a.includes('sha512') ||
    a.includes('sha-512') ||
    a.includes('aead') ||
    a.includes('gcm')
  ) {
    return 'strong';
  }
  return 'unknown';
}

function isLegacyTlsVersion(ver: string): boolean {
  const v = ver.trim().toLowerCase().replace(/[\s_-]+/g, '');
  return (
    v === 'sslv2' ||
    v === 'ssl2' ||
    v === 'sslv3' ||
    v === 'ssl3' ||
    v === 'tls1' ||
    v === 'tls1.0' ||
    v === 'tlsv1' ||
    v === 'tlsv1.0' ||
    v === 'tls10' ||
    v === 'tls1.1' ||
    v === 'tlsv1.1' ||
    v === 'tls11'
  );
}

export function normalizeVpnCryptoSection(
  raw: Record<string, unknown>
): NormalizedVpnCryptoEvidence {
  const rawIpsec = Array.isArray(raw.ipsecProfiles) ? raw.ipsecProfiles : null;
  const rawSsl = Array.isArray(raw.sslVpnPortals) ? raw.sslVpnPortals : null;

  const profilesTruncated =
    raw.profilesTruncated === true ||
    (rawIpsec !== null && rawIpsec.length > MAX_NETWORK_VPN_PROFILES) ||
    (rawSsl !== null && rawSsl.length > MAX_NETWORK_VPN_PROFILES);

  const ipsecProfiles: NormalizedIpsecProfile[] | null = rawIpsec
    ? rawIpsec
        .slice(0, MAX_NETWORK_VPN_PROFILES)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          name: asNullableStr(item.name, 64) ?? `ipsec-profile-${idx + 1}`,
          enabled: item.enabled !== false,
          ikeVersion: normalizeIkeVersion(item.ikeVersion),
          aggressiveModeEnabled: asNullableBool(item.aggressiveModeEnabled),
          phase1Encryption: asStrList(item.phase1Encryption, 16, 48),
          phase1Integrity: asStrList(item.phase1Integrity, 16, 48),
          phase1DhGroups: asIntList(item.phase1DhGroups, 16),
          phase2Encryption: asStrList(item.phase2Encryption, 16, 48),
          phase2Integrity: asStrList(item.phase2Integrity, 16, 48),
          pfsEnabled: asNullableBool(item.pfsEnabled),
          pfsDhGroup: asNullableInt(item.pfsDhGroup),
          authMethod: normalizeAuthMethod(item.authMethod),
          dpdEnabled: asNullableBool(item.dpdEnabled),
        }))
    : null;

  const sslVpnPortals: NormalizedSslVpnPortal[] | null = rawSsl
    ? rawSsl
        .slice(0, MAX_NETWORK_VPN_PROFILES)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          name: asNullableStr(item.name, 64) ?? `sslvpn-portal-${idx + 1}`,
          enabled: item.enabled !== false,
          minTlsVersion: asNullableStr(item.minTlsVersion, 32),
          enabledTlsVersions: asStrList(item.enabledTlsVersions, 8, 32),
          weakCiphers: asStrList(item.weakCiphers, 24, 64),
          mfaEnforced: asNullableBool(item.mfaEnforced),
          splitTunnelingEnabled: asNullableBool(item.splitTunnelingEnabled),
        }))
    : null;

  return {
    status: asNullableStr(raw.status, 32) ?? 'collected',
    ipsecEnabled: asNullableBool(raw.ipsecEnabled),
    sslVpnEnabled: asNullableBool(raw.sslVpnEnabled),
    ipsecProfiles,
    sslVpnPortals,
    runtimeNegotiationVerified: asNullableBool(raw.runtimeNegotiationVerified),
    profilesTruncated,
  };
}

export function evaluateVpnCryptoChecks(params: {
  readonly normalized: NormalizedVpnCryptoEvidence;
  readonly device: NetworkDeviceMetadata;
  readonly scope: NetworkBundleScopeMetadata;
  readonly evidenceId: string;
  readonly evidenceSource: string;
  readonly evidenceTimestamp: string;
  readonly minDhGroup: number;
}): AssessmentControlFindingDraft[] {
  const {
    normalized,
    device,
    scope,
    evidenceId,
    evidenceSource,
    evidenceTimestamp,
    minDhGroup,
  } = params;
  const drafts: AssessmentControlFindingDraft[] = [];
  const devLabel = `${device.hostname} (${device.vendorDisplayName})`;
  const runtimeNote =
    normalized.runtimeNegotiationVerified === true || scope.runtimeEnforcementVerified
      ? 'Independent runtime tunnel negotiation telemetry was included.'
      : 'Evaluated from sanitized offline VPN cryptographic profiles only; pre-shared keys and private keys are never retained, and live negotiated SA ciphers are not probed.';

  const activeIpsec = (normalized.ipsecProfiles ?? []).filter((p) => p.enabled);
  const activeSsl = (normalized.sslVpnPortals ?? []).filter((p) => p.enabled);

  // NET-VPN-001: IKE Protocol Version & Aggressive Mode Deprecation
  if (normalized.ipsecEnabled === false) {
    drafts.push({
      findingId: 'NET-VPN-001',
      moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
      controlId: 'NET-VPN-001',
      title: 'IPsec IKE Version Check Not Applicable (IPsec Disabled)',
      severity: 'Informational',
      resultStatus: 'not_applicable',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `IPsec VPN service is explicitly disabled in configuration on ${devLabel}.`,
      riskAndImpact: 'No active IPsec IKE attack surface is configured.',
      remediationGuidance: 'If IPsec tunnels are introduced later, enforce IKEv2 exclusively.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-77 Rev. 1', 'RFC 8221 IPsec Cryptography'],
    });
  } else if (normalized.ipsecProfiles === null || activeIpsec.length === 0) {
    drafts.push({
      findingId: 'NET-VPN-001',
      moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
      controlId: 'NET-VPN-001',
      title: 'IPsec IKE Protocol Version Posture Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No active IPsec profiles were provided in modules.vpnCrypto.ipsecProfiles for ${devLabel} while ipsecEnabled is not false.`,
      riskAndImpact: 'Legacy IKEv1—especially Aggressive Mode—exposes peer identity and enables offline PSK hash cracking.',
      remediationGuidance: 'Export active IPsec Phase 1/2 cryptographic proposal metadata in modules.vpnCrypto.ipsecProfiles.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['NIST SP 800-77 Rev. 1', 'RFC 8221 IPsec Cryptography'],
    });
  } else {
    const aggressiveProfiles = activeIpsec.filter((p) => p.aggressiveModeEnabled === true);
    const ikev1Profiles = activeIpsec.filter(
      (p) => p.ikeVersion === 'ikev1' || p.ikeVersion === 'ikev1_and_ikev2'
    );
    const unknownIke = activeIpsec.filter((p) => p.ikeVersion === 'unknown');

    if (aggressiveProfiles.length > 0) {
      drafts.push({
        findingId: 'NET-VPN-001',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-001',
        title: `IKEv1 Aggressive Mode Enabled on ${aggressiveProfiles.length} IPsec Profile(s)`,
        severity: 'Critical',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Active IPsec profile(s) on ${devLabel} enable IKEv1 Aggressive Mode: ${aggressiveProfiles.map((p) => p.name).join(', ')}. ${runtimeNote}`,
        riskAndImpact:
          'IKEv1 Aggressive Mode transmits unencrypted peer identities and an authentication hash in cleartext during initial negotiation, enabling offline brute-force cracking.',
        remediationGuidance:
          'Disable IKEv1 Aggressive Mode immediately and migrate all site-to-site and remote-access IPsec profiles to IKEv2.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['NIST SP 800-77 Rev. 1', 'RFC 8221 IPsec Cryptography'],
      });
    } else if (ikev1Profiles.length > 0) {
      drafts.push({
        findingId: 'NET-VPN-001',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-001',
        title: `Deprecated IKEv1 Permitted on ${ikev1Profiles.length} Active IPsec Profile(s)`,
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Active IPsec profile(s) on ${devLabel} allow deprecated IKEv1: ${ikev1Profiles.map((p) => `${p.name} (${p.ikeVersion})`).join(', ')}. ${runtimeNote}`,
        riskAndImpact:
          'IKEv1 is formally deprecated by RFC 9395 and lacks modern cryptographic agility, DoS resilience, and simplified state machine protections provided by IKEv2.',
        remediationGuidance: 'Migrate IPsec peers to IKEv2-only profiles and retire legacy IKEv1 negotiations.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['NIST SP 800-77 Rev. 1', 'RFC 9395 IKEv1 Deprecation'],
      });
    } else if (unknownIke.length > 0) {
      drafts.push({
        findingId: 'NET-VPN-001',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-001',
        title: `IKE Protocol Version Unverified on ${unknownIke.length} Profile(s)`,
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `IKE version was missing or unrecognized for profile(s) on ${devLabel}: ${unknownIke.map((p) => p.name).join(', ')}.`,
        riskAndImpact: 'Unverified IKE versions may permit legacy IKEv1 downgrade.',
        remediationGuidance: 'Include explicit ikeVersion metadata (ikev2 / ikev1) for every IPsec profile.',
        confidence: 'Low',
        evidenceQuality: 'partial',
        benchmarkMapping: ['NIST SP 800-77 Rev. 1', 'RFC 9395 IKEv1 Deprecation'],
      });
    } else {
      drafts.push({
        findingId: 'NET-VPN-001',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-001',
        title: `All ${activeIpsec.length} Active IPsec Profile(s) Enforce IKEv2`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `All ${activeIpsec.length} active IPsec profile(s) on ${devLabel} enforce IKEv2 with Aggressive Mode disabled. ${runtimeNote}`,
        riskAndImpact: 'IKEv2-only enforcement prevents IKEv1 downgrade and aggressive-mode hash exposure.',
        remediationGuidance: 'Maintain IKEv2-only templates for new VPN peer onboarding.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['NIST SP 800-77 Rev. 1', 'RFC 9395 IKEv1 Deprecation'],
      });
    }
  }

  // NET-VPN-002: IPsec Phase 1 / Phase 2 Cipher & Integrity Algorithms
  if (normalized.ipsecEnabled === false) {
    drafts.push({
      findingId: 'NET-VPN-002',
      moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
      controlId: 'NET-VPN-002',
      title: 'IPsec Encryption & Integrity Algorithms Not Applicable (IPsec Disabled)',
      severity: 'Informational',
      resultStatus: 'not_applicable',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `IPsec is disabled on ${devLabel}; Phase 1/2 cipher inspection is not applicable.`,
      riskAndImpact: 'No IPsec proposals are active.',
      remediationGuidance: 'Use AES-256-GCM / SHA-256+ if IPsec is enabled in the future.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 8221 IPsec Cryptography', 'NIST SP 800-77 Rev. 1'],
    });
  } else if (activeIpsec.length === 0) {
    drafts.push({
      findingId: 'NET-VPN-002',
      moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
      controlId: 'NET-VPN-002',
      title: 'IPsec Phase 1/2 Encryption & Integrity Posture Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No active IPsec proposals were available for ${devLabel} to verify encryption and integrity algorithms.`,
      riskAndImpact: 'Weak IPsec ciphers (DES/3DES/NULL) and integrity hashes (MD5/SHA-1) compromise tunnel confidentiality and authenticity.',
      remediationGuidance: 'Include phase1Encryption, phase1Integrity, phase2Encryption, and phase2Integrity arrays per profile.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['RFC 8221 IPsec Cryptography', 'NIST SP 800-77 Rev. 1'],
    });
  } else {
    const weakCryptoIssues: string[] = [];
    const sha1Issues: string[] = [];
    const missingProposalProfiles: string[] = [];

    for (const p of activeIpsec) {
      const encs = [...p.phase1Encryption, ...p.phase2Encryption];
      const ints = [...p.phase1Integrity, ...p.phase2Integrity];
      if (encs.length === 0 && ints.length === 0) {
        missingProposalProfiles.push(p.name);
        continue;
      }
      for (const e of encs) {
        if (classifyEncryptionAlgo(e) === 'weak') {
          weakCryptoIssues.push(`${p.name}: weak encryption '${e}'`);
        }
      }
      for (const i of ints) {
        const cls = classifyIntegrityAlgo(i);
        if (cls === 'weak') {
          weakCryptoIssues.push(`${p.name}: weak integrity '${i}'`);
        } else if (cls === 'legacy_sha1') {
          sha1Issues.push(`${p.name}: legacy SHA-1 integrity '${i}'`);
        }
      }
    }

    if (weakCryptoIssues.length > 0) {
      drafts.push({
        findingId: 'NET-VPN-002',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-002',
        title: `Broken/Weak IPsec Ciphers or MD5 Integrity Configured (${weakCryptoIssues.length} Issue(s))`,
        severity: 'Critical',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Weak cryptographic algorithms detected in IPsec proposals on ${devLabel}: ${weakCryptoIssues.join('; ')}. ${runtimeNote}`,
        riskAndImpact:
          'DES, 3DES (Sweet32), NULL encryption, and MD5 integrity are cryptographically broken and permit passive decryption or packet forgery.',
        remediationGuidance:
          'Remove DES, 3DES, NULL, RC4, and MD5 from all Phase 1 and Phase 2 proposals; standardize on AES-256-GCM (or AES-256-CBC + HMAC-SHA-256/384).',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 8221 IPsec Cryptography', 'NIST SP 800-77 Rev. 1'],
      });
    } else if (sha1Issues.length > 0) {
      drafts.push({
        findingId: 'NET-VPN-002',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-002',
        title: `Legacy SHA-1 Integrity Permitted in IPsec Proposals (${sha1Issues.length} Occurrence(s))`,
        severity: 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `IPsec proposal(s) on ${devLabel} still allow SHA-1 integrity: ${sha1Issues.join('; ')}. ${runtimeNote}`,
        riskAndImpact: 'SHA-1 is deprecated for cryptographic integrity in modern enterprise IPsec baselines.',
        remediationGuidance: 'Replace SHA-1 proposals with AEAD (AES-GCM) or SHA-256 / SHA-384 / SHA-512 integrity.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 8221 IPsec Cryptography', 'NIST SP 800-77 Rev. 1'],
      });
    } else if (missingProposalProfiles.length > 0) {
      drafts.push({
        findingId: 'NET-VPN-002',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-002',
        title: `IPsec Proposal Algorithm Lists Missing for ${missingProposalProfiles.length} Profile(s)`,
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `IPsec profile(s) on ${devLabel} did not include encryption/integrity lists: ${missingProposalProfiles.join(', ')}.`,
        riskAndImpact: 'Missing proposal metadata prevents verifying strong cipher enforcement.',
        remediationGuidance: 'Populate Phase 1 and Phase 2 encryption/integrity algorithm arrays.',
        confidence: 'Low',
        evidenceQuality: 'partial',
        benchmarkMapping: ['RFC 8221 IPsec Cryptography', 'NIST SP 800-77 Rev. 1'],
      });
    } else {
      drafts.push({
        findingId: 'NET-VPN-002',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-002',
        title: 'IPsec Phase 1 & Phase 2 Proposals Enforce Strong AES / SHA-2 Cryptography',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `All ${activeIpsec.length} active IPsec profile(s) on ${devLabel} specify modern AES/ChaCha20 encryption and SHA-2/AEAD integrity with zero weak algorithms. ${runtimeNote}`,
        riskAndImpact: 'Strong AEAD/AES and SHA-2 proposals protect VPN tunnel confidentiality and integrity.',
        remediationGuidance: 'Periodically confirm live negotiated SAs match configured high-strength proposals.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 8221 IPsec Cryptography', 'NIST SP 800-77 Rev. 1'],
      });
    }
  }

  // NET-VPN-003: Diffie-Hellman (DH) Group Strength & Perfect Forward Secrecy (PFS)
  if (normalized.ipsecEnabled === false) {
    drafts.push({
      findingId: 'NET-VPN-003',
      moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
      controlId: 'NET-VPN-003',
      title: 'IPsec DH Group & PFS Not Applicable (IPsec Disabled)',
      severity: 'Informational',
      resultStatus: 'not_applicable',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `IPsec is disabled on ${devLabel}; DH group and PFS checks are not applicable.`,
      riskAndImpact: 'No IPsec key exchanges are configured.',
      remediationGuidance: `Enforce DH group >= ${minDhGroup} (preferring ECP 19/20/21) and PFS if IPsec is enabled.`,
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 8221 IPsec Cryptography', 'NIST SP 800-77 Rev. 1'],
    });
  } else if (activeIpsec.length === 0) {
    drafts.push({
      findingId: 'NET-VPN-003',
      moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
      controlId: 'NET-VPN-003',
      title: 'IPsec DH Group Strength & PFS Posture Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No active IPsec profiles were provided to evaluate DH groups or PFS on ${devLabel}.`,
      riskAndImpact: 'Weak DH groups (1/2/5) and disabled PFS expose historical captured VPN traffic to retroactive decryption.',
      remediationGuidance: 'Include phase1DhGroups, pfsEnabled, and pfsDhGroup per IPsec profile.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['RFC 8221 IPsec Cryptography', 'NIST SP 800-77 Rev. 1'],
    });
  } else {
    const weakDhOrNoPfs: string[] = [];
    const incompleteDhPfs: string[] = [];

    for (const p of activeIpsec) {
      if (p.phase1DhGroups.length === 0 && p.pfsEnabled === null) {
        incompleteDhPfs.push(p.name);
        continue;
      }
      const badP1 = p.phase1DhGroups.filter((g) => g < minDhGroup);
      if (badP1.length > 0) {
        weakDhOrNoPfs.push(`${p.name}: Phase 1 DH group(s) [${badP1.join(', ')}] < ${minDhGroup}`);
      }
      if (p.pfsEnabled === false) {
        weakDhOrNoPfs.push(`${p.name}: Perfect Forward Secrecy (PFS) disabled`);
      } else if (p.pfsEnabled === true && p.pfsDhGroup !== null && p.pfsDhGroup < minDhGroup) {
        weakDhOrNoPfs.push(`${p.name}: Phase 2 PFS DH group ${p.pfsDhGroup} < ${minDhGroup}`);
      } else if (p.pfsEnabled === null) {
        incompleteDhPfs.push(`${p.name} (pfsEnabled omitted)`);
      }
    }

    if (weakDhOrNoPfs.length > 0) {
      drafts.push({
        findingId: 'NET-VPN-003',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-003',
        title: `Weak Diffie-Hellman Groups (< ${minDhGroup}) or Missing PFS Detected (${weakDhOrNoPfs.length} Issue(s))`,
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Key-exchange weaknesses on ${devLabel}: ${weakDhOrNoPfs.join('; ')}. ${runtimeNote}`,
        riskAndImpact:
          'DH groups 1/2/5 (768–1536-bit MODP) are vulnerable to discrete-log precomputation attacks, and disabling PFS allows compromise of a long-term key to decrypt recorded past sessions.',
        remediationGuidance: `Enforce DH Group >= ${minDhGroup} (preferring ECP Group 19/20/21 or MODP Group 14+) in Phase 1 and enable Phase 2 PFS with Group >= ${minDhGroup}.`,
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 8221 IPsec Cryptography', 'NIST SP 800-77 Rev. 1'],
      });
    } else if (incompleteDhPfs.length > 0) {
      drafts.push({
        findingId: 'NET-VPN-003',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-003',
        title: `IPsec DH Group or PFS Metadata Incomplete (${incompleteDhPfs.length} Profile(s))`,
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Missing DH/PFS fields on ${devLabel}: ${incompleteDhPfs.join(', ')}.`,
        riskAndImpact: 'Missing DH/PFS evidence prevents confirming forward secrecy.',
        remediationGuidance: 'Include phase1DhGroups, pfsEnabled, and pfsDhGroup for all active IPsec profiles.',
        confidence: 'Low',
        evidenceQuality: 'partial',
        benchmarkMapping: ['RFC 8221 IPsec Cryptography', 'NIST SP 800-77 Rev. 1'],
      });
    } else {
      drafts.push({
        findingId: 'NET-VPN-003',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-003',
        title: `All Active IPsec Profiles Enforce PFS & DH Group >= ${minDhGroup}`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `All ${activeIpsec.length} active IPsec profile(s) on ${devLabel} enforce DH groups >= ${minDhGroup} and Phase 2 Perfect Forward Secrecy (PFS). ${runtimeNote}`,
        riskAndImpact: 'Strong DH groups and PFS protect tunnel session keys against retroactive decryption.',
        remediationGuidance: 'Prefer Elliptic Curve DH groups (19/20/21) during future peer upgrades.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 8221 IPsec Cryptography', 'NIST SP 800-77 Rev. 1'],
      });
    }
  }

  // NET-VPN-004: SSL-VPN Portal TLS Protocol & Cipher Suite Hardening
  if (normalized.sslVpnEnabled === false) {
    drafts.push({
      findingId: 'NET-VPN-004',
      moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
      controlId: 'NET-VPN-004',
      title: 'SSL-VPN TLS Posture Not Applicable (SSL-VPN Disabled)',
      severity: 'Informational',
      resultStatus: 'not_applicable',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `SSL-VPN remote-access portal is explicitly disabled on ${devLabel}.`,
      riskAndImpact: 'Disabling unused SSL-VPN portals eliminates internet-facing TLS VPN attack surface.',
      remediationGuidance: 'Keep SSL-VPN disabled unless explicitly required for remote access.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-52 Rev. 2 TLS Guidelines', 'CISA SSL-VPN Hardening'],
    });
  } else if (normalized.sslVpnPortals === null || activeSsl.length === 0) {
    drafts.push({
      findingId: 'NET-VPN-004',
      moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
      controlId: 'NET-VPN-004',
      title: 'SSL-VPN Portal TLS Protocol & Cipher Posture Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No active sslVpnPortals records were provided for ${devLabel} while sslVpnEnabled is not false.`,
      riskAndImpact: 'Permitting TLS 1.0/1.1 or weak RC4/3DES ciphers on SSL-VPN portals exposes remote access sessions to downgrade attacks.',
      remediationGuidance: 'Export SSL-VPN TLS version and cipher posture in modules.vpnCrypto.sslVpnPortals.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['NIST SP 800-52 Rev. 2 TLS Guidelines', 'CISA SSL-VPN Hardening'],
    });
  } else {
    const legacyTlsIssues: string[] = [];
    const weakCipherIssues: string[] = [];
    const incompleteSsl: string[] = [];

    for (const portal of activeSsl) {
      const hasMin = portal.minTlsVersion !== null;
      const hasList = portal.enabledTlsVersions.length > 0;
      if (!hasMin && !hasList) {
        incompleteSsl.push(portal.name);
        continue;
      }
      if (portal.minTlsVersion && isLegacyTlsVersion(portal.minTlsVersion)) {
        legacyTlsIssues.push(`${portal.name} (minTls=${portal.minTlsVersion})`);
      }
      const badVers = portal.enabledTlsVersions.filter(isLegacyTlsVersion);
      if (badVers.length > 0) {
        legacyTlsIssues.push(`${portal.name} (enabled=${badVers.join(', ')})`);
      }
      if (portal.weakCiphers.length > 0) {
        weakCipherIssues.push(`${portal.name} (weakCiphers=${portal.weakCiphers.join(', ')})`);
      }
    }

    if (legacyTlsIssues.length > 0 || weakCipherIssues.length > 0) {
      drafts.push({
        findingId: 'NET-VPN-004',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-004',
        title: 'SSL-VPN Portal Permits Deprecated TLS (< 1.2) or Weak Cipher Suites',
        severity: legacyTlsIssues.length > 0 ? 'High' : 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `SSL-VPN cryptographic issues on ${devLabel}: ${[...legacyTlsIssues, ...weakCipherIssues].join('; ')}. ${runtimeNote}`,
        riskAndImpact:
          'Supporting SSLv3, TLS 1.0/1.1, or weak RC4/3DES/CBC-SHA1 ciphers on internet-facing VPN portals exposes remote user sessions to downgrade and padding-oracle attacks.',
        remediationGuidance:
          'Restrict all SSL-VPN portals to TLS 1.2 and TLS 1.3 exclusively using forward-secret ECDHE + AES-GCM / ChaCha20-Poly1305 cipher suites.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['NIST SP 800-52 Rev. 2 TLS Guidelines', 'CISA SSL-VPN Hardening'],
      });
    } else if (incompleteSsl.length > 0) {
      drafts.push({
        findingId: 'NET-VPN-004',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-004',
        title: `SSL-VPN TLS Version Metadata Incomplete (${incompleteSsl.length} Portal(s))`,
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `TLS version configuration was missing for SSL-VPN portal(s) on ${devLabel}: ${incompleteSsl.join(', ')}.`,
        riskAndImpact: 'Missing TLS version metadata prevents verifying TLS 1.2/1.3 enforcement.',
        remediationGuidance: 'Include minTlsVersion and enabledTlsVersions for every active SSL-VPN portal.',
        confidence: 'Low',
        evidenceQuality: 'partial',
        benchmarkMapping: ['NIST SP 800-52 Rev. 2 TLS Guidelines', 'CISA SSL-VPN Hardening'],
      });
    } else {
      drafts.push({
        findingId: 'NET-VPN-004',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-004',
        title: `All ${activeSsl.length} SSL-VPN Portal(s) Enforce TLS 1.2/1.3 Without Weak Ciphers`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `All ${activeSsl.length} active SSL-VPN portal(s) on ${devLabel} enforce TLS 1.2+ with zero reported weak cipher suites. ${runtimeNote}`,
        riskAndImpact: 'Modern TLS 1.2/1.3 configuration protects remote-access VPN portals against downgrade attacks.',
        remediationGuidance: 'Validate live TLS handshake externally during scheduled security testing.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['NIST SP 800-52 Rev. 2 TLS Guidelines', 'CISA SSL-VPN Hardening'],
      });
    }
  }

  // NET-VPN-005: Remote-Access MFA & IPsec Peer Authentication Hygiene
  if (normalized.ipsecEnabled === false && normalized.sslVpnEnabled === false) {
    drafts.push({
      findingId: 'NET-VPN-005',
      moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
      controlId: 'NET-VPN-005',
      title: 'VPN Authentication & MFA Posture Not Applicable (VPN Services Disabled)',
      severity: 'Informational',
      resultStatus: 'not_applicable',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Both IPsec and SSL-VPN are disabled on ${devLabel}.`,
      riskAndImpact: 'No VPN authentication surface is configured.',
      remediationGuidance: 'Enforce phishing-resistant MFA and certificate-based auth if VPN services are enabled.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['NIST SP 800-77 Rev. 1', 'CISA Remote Access MFA Guidance'],
    });
  } else {
    const sslMissingMfa = activeSsl.filter((p) => p.mfaEnforced === false);
    const ipsecUsingPsk = activeIpsec.filter((p) => p.authMethod === 'pre_shared_auth');
    const ipsecMissingDpd = activeIpsec.filter((p) => p.dpdEnabled === false);
    const hasAnyAuthInfo =
      activeSsl.some((p) => p.mfaEnforced !== null) ||
      activeIpsec.some((p) => p.authMethod !== 'unknown');

    if (sslMissingMfa.length > 0) {
      drafts.push({
        findingId: 'NET-VPN-005',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-005',
        title: `Remote-Access SSL-VPN Portal(s) Lack Multi-Factor Authentication (${sslMissingMfa.length})`,
        severity: 'Critical',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Active SSL-VPN portal(s) on ${devLabel} report mfaEnforced=false: ${sslMissingMfa.map((p) => p.name).join(', ')}.`,
        riskAndImpact:
          'Single-factor password authentication on internet-facing VPN gateways is a leading initial-access vector for ransomware and credential-stuffing intrusions.',
        remediationGuidance:
          'Enforce phishing-resistant MFA (SAML/OIDC IdP with FIDO2/WebAuthn or certificate + OTP) across all remote-access VPN portals.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CISA Remote Access MFA Guidance', 'NIST SP 800-77 Rev. 1'],
      });
    } else if (ipsecUsingPsk.length > 0 || ipsecMissingDpd.length > 0) {
      const notes: string[] = [];
      if (ipsecUsingPsk.length > 0) {
        notes.push(
          `${ipsecUsingPsk.length} IPsec profile(s) rely on pre-shared authentication instead of X.509 certificates (${ipsecUsingPsk.map((p) => p.name).join(', ')})`
        );
      }
      if (ipsecMissingDpd.length > 0) {
        notes.push(
          `${ipsecMissingDpd.length} IPsec profile(s) disable Dead Peer Detection (${ipsecMissingDpd.map((p) => p.name).join(', ')})`
        );
      }
      drafts.push({
        findingId: 'NET-VPN-005',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-005',
        title: 'IPsec Peer Authentication Uses Pre-Shared Keys or Lacks Dead Peer Detection',
        severity: 'Medium',
        resultStatus: 'warning',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `VPN authentication hygiene notes on ${devLabel}: ${notes.join('; ')}. Raw pre-shared keys are strictly scrubbed and never stored.`,
        riskAndImpact:
          'Pre-shared key rotation scales poorly and risks reuse across sites compared to PKI/X.509 certificate authentication; disabled DPD delays stale-tunnel cleanup.',
        remediationGuidance:
          'Prefer enterprise PKI X.509 certificate authentication for IPsec peers and enable Dead Peer Detection (DPD) across all tunnels.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['NIST SP 800-77 Rev. 1'],
      });
    } else if (!hasAnyAuthInfo) {
      drafts.push({
        findingId: 'NET-VPN-005',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-005',
        title: 'VPN Authentication Method & Remote-Access MFA Posture Unverified',
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Neither SSL-VPN mfaEnforced nor IPsec authMethod metadata was provided for ${devLabel}.`,
        riskAndImpact: 'Unverified VPN authentication settings may leave remote access protected by single-factor credentials.',
        remediationGuidance: 'Include mfaEnforced on sslVpnPortals and authMethod/dpdEnabled on ipsecProfiles.',
        confidence: 'Low',
        evidenceQuality: 'partial',
        benchmarkMapping: ['CISA Remote Access MFA Guidance', 'NIST SP 800-77 Rev. 1'],
      });
    } else {
      drafts.push({
        findingId: 'NET-VPN-005',
        moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
        controlId: 'NET-VPN-005',
        title: 'VPN Authentication Enforces Remote-Access MFA & Certificate/Hardened IPsec Peer Auth',
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Configured VPN gateways on ${devLabel} enforce MFA on active SSL-VPN portals and certificate/strong peer authentication with DPD on active IPsec profiles.`,
        riskAndImpact: 'Strong VPN peer and remote-user authentication significantly reduces unauthorized perimeter access.',
        remediationGuidance: 'Monitor certificate expiration dates and IdP conditional access policies continuously.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['CISA Remote Access MFA Guidance', 'NIST SP 800-77 Rev. 1'],
      });
    }
  }

  return drafts;
}

export const netVpnIpsecTlsCryptoModule: ExecutableAssessmentModule = {
  id: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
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
            evidenceId: NET_VPN_CRYPTO_EVIDENCE_ID,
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
            evidenceId: NET_VPN_CRYPTO_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const section = parsed.bundle.modules.vpnCrypto;
    if (!section || typeof section !== 'object' || Array.isArray(section)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_VPN_CRYPTO_SECTION',
            stage: 'evidence_collection',
            message:
              'Network & Firewall offline bundle does not include the required modules.vpnCrypto section.',
            evidenceId: NET_VPN_CRYPTO_EVIDENCE_ID,
            recoverable: true,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildNetworkSectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: NET_VPN_CRYPTO_EVIDENCE_ID,
      sectionName: 'vpnCrypto',
      sectionData: section as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [NET_VPN_CRYPTO_EVIDENCE_ID],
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
        missingRequiredEvidenceIds: [NET_VPN_CRYPTO_EVIDENCE_ID],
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
    const normalized = normalizeVpnCryptoSection(section);

    const rawMinDh = Number(context.moduleSettings?.minDhGroup);
    const minDhGroup =
      Number.isFinite(rawMinDh) && rawMinDh >= 14 && rawMinDh <= 21
        ? Math.floor(rawMinDh)
        : 14;

    return evaluateVpnCryptoChecks({
      normalized,
      device,
      scope,
      evidenceId: ev.evidenceId,
      evidenceSource: `offline_bundle:${content.schemaId}@${content.schemaVersion}`,
      evidenceTimestamp: ev.collectedAt,
      minDhGroup,
    });
  },
};
