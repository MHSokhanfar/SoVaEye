import type {
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  CollectedEvidenceBatch,
  ExecutableAssessmentModule,
  ValidatedEvidenceBatch,
} from '../types.ts';
import {
  MAX_NETWORK_ACLS,
  MAX_NETWORK_SNMP_ENTRIES,
  buildNetworkSectionEvidence,
  checkNetworkDeviceScopeMatch,
  parseAndValidateNetworkOfflineBundle,
  type NetworkBundleScopeMetadata,
  type NetworkDeviceMetadata,
} from './bundleSchema.ts';

export const NET_SNMP_HARDENING_MODULE_ID = 'net_snmp_hardening';
export const NET_SNMP_CONFIG_EVIDENCE_ID = 'net_snmp_config';

export type SnmpAccessMode = 'ro' | 'rw' | 'unknown';
export type SnmpV3SecurityLevel = 'authPriv' | 'authNoPriv' | 'noAuthNoPriv' | 'unknown';

export interface NormalizedSnmpLegacyBinding {
  readonly label: string;
  readonly version: 'v1' | 'v2c' | 'v1_v2c' | 'unknown';
  readonly accessMode: SnmpAccessMode;
  readonly isDefaultNameIndicator: boolean | null;
  readonly aclApplied: boolean | null;
  readonly allowedSourceCidrs: readonly string[];
}

export interface NormalizedSnmpV3UserRecord {
  readonly username: string;
  readonly groupName: string | null;
  readonly securityLevel: SnmpV3SecurityLevel;
  readonly authAlgorithm: string | null;
  readonly privAlgorithm: string | null;
  readonly accessMode: SnmpAccessMode;
  readonly aclApplied: boolean | null;
}

export interface NormalizedSnmpTrapTarget {
  readonly host: string;
  readonly version: 'v1' | 'v2c' | 'v3' | 'unknown';
  readonly securityLevel: SnmpV3SecurityLevel | null;
  readonly informEnabled: boolean | null;
}

export interface NormalizedSnmpEvidence {
  readonly status: string;
  readonly snmpEnabled: boolean | null;
  readonly v1Enabled: boolean | null;
  readonly v2cEnabled: boolean | null;
  readonly v3Enabled: boolean | null;
  readonly defaultNameIndicatorDetected: boolean | null;
  readonly globalAclApplied: boolean | null;
  readonly allowedSourceCidrs: readonly string[];
  readonly legacyBindings: readonly NormalizedSnmpLegacyBinding[] | null;
  readonly v3Users: readonly NormalizedSnmpV3UserRecord[] | null;
  readonly trapsEnabled: boolean | null;
  readonly trapTargets: readonly NormalizedSnmpTrapTarget[] | null;
  readonly runtimePollingVerified: boolean | null;
  readonly entriesTruncated: boolean;
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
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

function normalizeAccessMode(raw: unknown): SnmpAccessMode {
  if (typeof raw !== 'string') return 'unknown';
  const v = raw.trim().toLowerCase();
  if (v === 'ro' || v === 'read-only' || v === 'read_only' || v === 'readonly') return 'ro';
  if (v === 'rw' || v === 'read-write' || v === 'read_write' || v === 'readwrite') return 'rw';
  return 'unknown';
}

function normalizeV3SecurityLevel(raw: unknown): SnmpV3SecurityLevel {
  if (typeof raw !== 'string') return 'unknown';
  const v = raw.trim().toLowerCase().replace(/[\s_-]+/g, '');
  if (v === 'authpriv' || v === 'priv') return 'authPriv';
  if (v === 'authnopriv' || v === 'auth') return 'authNoPriv';
  if (v === 'noauthnopriv' || v === 'noauth') return 'noAuthNoPriv';
  return 'unknown';
}

function normalizeSnmpVersion(raw: unknown): 'v1' | 'v2c' | 'v1_v2c' | 'unknown' {
  if (typeof raw !== 'string') return 'unknown';
  const v = raw.trim().toLowerCase();
  if (v === '1' || v === 'v1' || v === 'snmpv1') return 'v1';
  if (v === '2' || v === '2c' || v === 'v2c' || v === 'snmpv2c') return 'v2c';
  if (v === 'v1_v2c' || v === '1/2c' || v === 'v1/v2c') return 'v1_v2c';
  return 'unknown';
}

function normalizeTrapVersion(raw: unknown): 'v1' | 'v2c' | 'v3' | 'unknown' {
  if (typeof raw !== 'string') return 'unknown';
  const v = raw.trim().toLowerCase();
  if (v === '1' || v === 'v1' || v === 'snmpv1') return 'v1';
  if (v === '2' || v === '2c' || v === 'v2c' || v === 'snmpv2c') return 'v2c';
  if (v === '3' || v === 'v3' || v === 'snmpv3') return 'v3';
  return 'unknown';
}

function isWildcardSource(cidr: string): boolean {
  const n = cidr.trim().toLowerCase();
  return n === '0.0.0.0/0' || n === '::/0' || n === 'any' || n === '*';
}

function isStrongSnmpv3Auth(algo: string | null): 'strong' | 'legacy_sha1' | 'weak' | 'unknown' {
  if (!algo) return 'unknown';
  const a = algo.trim().toLowerCase().replace(/[\s_-]+/g, '');
  if (a.includes('sha256') || a.includes('sha384') || a.includes('sha512') || a === 'sha2') {
    return 'strong';
  }
  if (a === 'sha' || a === 'sha1' || a === 'hmacsha1') return 'legacy_sha1';
  if (a.includes('md5') || a === 'none') return 'weak';
  return 'unknown';
}

function getSnmpv3PrivStrength(
  algo: string | null,
  minAesBits: number
): 'strong' | 'below_min_aes' | 'weak' | 'unknown' {
  if (!algo) return 'unknown';
  const a = algo.trim().toLowerCase().replace(/[\s_-]+/g, '');
  if (a === 'none' || a.includes('des') || a.includes('3des') || a.includes('rc4')) {
    return 'weak';
  }
  if (a.includes('aes256')) return 'strong';
  if (a.includes('aes192')) return minAesBits <= 192 ? 'strong' : 'below_min_aes';
  if (a === 'aes' || a.includes('aes128')) return minAesBits <= 128 ? 'strong' : 'below_min_aes';
  return 'unknown';
}

export function normalizeSnmpSection(raw: Record<string, unknown>): NormalizedSnmpEvidence {
  const rawLegacy = Array.isArray(raw.legacyBindings) ? raw.legacyBindings : null;
  const rawUsers = Array.isArray(raw.v3Users) ? raw.v3Users : null;
  const rawTraps = Array.isArray(raw.trapTargets) ? raw.trapTargets : null;

  const entriesTruncated =
    raw.entriesTruncated === true ||
    (rawLegacy !== null && rawLegacy.length > MAX_NETWORK_SNMP_ENTRIES) ||
    (rawUsers !== null && rawUsers.length > MAX_NETWORK_SNMP_ENTRIES) ||
    (rawTraps !== null && rawTraps.length > MAX_NETWORK_SNMP_ENTRIES);

  const legacyBindings: NormalizedSnmpLegacyBinding[] | null = rawLegacy
    ? rawLegacy
        .slice(0, MAX_NETWORK_SNMP_ENTRIES)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          label: asNullableStr(item.label, 64) ?? `legacy-entry-${idx + 1}`,
          version: normalizeSnmpVersion(item.version),
          accessMode: normalizeAccessMode(item.accessMode),
          isDefaultNameIndicator: asNullableBool(item.isDefaultNameIndicator),
          aclApplied: asNullableBool(item.aclApplied),
          allowedSourceCidrs: asStrList(item.allowedSourceCidrs, MAX_NETWORK_ACLS, 64),
        }))
    : null;

  const v3Users: NormalizedSnmpV3UserRecord[] | null = rawUsers
    ? rawUsers
        .slice(0, MAX_NETWORK_SNMP_ENTRIES)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          username: asNullableStr(item.username, 64) ?? `snmpv3-user-${idx + 1}`,
          groupName: asNullableStr(item.groupName, 64),
          securityLevel: normalizeV3SecurityLevel(item.securityLevel),
          authAlgorithm: asNullableStr(item.authAlgorithm, 32),
          privAlgorithm: asNullableStr(item.privAlgorithm, 32),
          accessMode: normalizeAccessMode(item.accessMode),
          aclApplied: asNullableBool(item.aclApplied),
        }))
    : null;

  const trapTargets: NormalizedSnmpTrapTarget[] | null = rawTraps
    ? rawTraps
        .slice(0, MAX_NETWORK_SNMP_ENTRIES)
        .filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === 'object' && !Array.isArray(item))
        )
        .map((item, idx) => ({
          host: asNullableStr(item.host, 96) ?? `trap-host-${idx + 1}`,
          version: normalizeTrapVersion(item.version),
          securityLevel:
            item.securityLevel !== undefined && item.securityLevel !== null
              ? normalizeV3SecurityLevel(item.securityLevel)
              : null,
          informEnabled: asNullableBool(item.informEnabled),
        }))
    : null;

  return {
    status: asNullableStr(raw.status, 32) ?? 'collected',
    snmpEnabled: asNullableBool(raw.snmpEnabled),
    v1Enabled: asNullableBool(raw.v1Enabled),
    v2cEnabled: asNullableBool(raw.v2cEnabled),
    v3Enabled: asNullableBool(raw.v3Enabled),
    defaultNameIndicatorDetected: asNullableBool(raw.defaultNameIndicatorDetected),
    globalAclApplied: asNullableBool(raw.globalAclApplied),
    allowedSourceCidrs: asStrList(raw.allowedSourceCidrs, MAX_NETWORK_ACLS, 64),
    legacyBindings,
    v3Users,
    trapsEnabled: asNullableBool(raw.trapsEnabled),
    trapTargets,
    runtimePollingVerified: asNullableBool(raw.runtimePollingVerified),
    entriesTruncated,
  };
}

export function evaluateSnmpHardeningChecks(params: {
  readonly normalized: NormalizedSnmpEvidence;
  readonly device: NetworkDeviceMetadata;
  readonly scope: NetworkBundleScopeMetadata;
  readonly evidenceId: string;
  readonly evidenceSource: string;
  readonly evidenceTimestamp: string;
  readonly minSnmpv3AesKeyBits: number;
}): AssessmentControlFindingDraft[] {
  const {
    normalized,
    device,
    scope,
    evidenceId,
    evidenceSource,
    evidenceTimestamp,
    minSnmpv3AesKeyBits,
  } = params;
  const drafts: AssessmentControlFindingDraft[] = [];
  const devLabel = `${device.hostname} (${device.vendorDisplayName})`;
  const runtimeNote =
    normalized.runtimePollingVerified === true || scope.runtimeEnforcementVerified
      ? 'Independent runtime SNMP reachability metadata was included.'
      : 'Evaluated from sanitized offline configuration metadata only; community strings and SNMPv3 keys are never retained, and live UDP/161 polling reachability is not verified.';

  // If SNMP is explicitly disabled across the device, emit clean PASS for deprecation and N/A for active-SNMP checks
  if (normalized.snmpEnabled === false) {
    drafts.push({
      findingId: 'NET-SNMP-001',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-001',
      title: 'SNMP Subsystem Disabled in Device Configuration',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Offline configuration for ${devLabel} reports snmpEnabled=false; SNMPv1, SNMPv2c, and SNMPv3 polling are disabled. ${runtimeNote}`,
      riskAndImpact: 'Disabling unused SNMP listeners eliminates community-string and MIB reconnaissance attack surface.',
      remediationGuidance: 'Maintain configuration baselines so SNMP remains disabled unless required for authenticated monitoring.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'CIS Network Device Benchmark — SNMP Hardening'],
    });
    for (const [cid, title] of [
      ['NET-SNMP-002', 'SNMPv3 AuthPriv Cryptography Not Applicable (SNMP Disabled)'],
      ['NET-SNMP-003', 'SNMP Source ACL Restriction Not Applicable (SNMP Disabled)'],
      ['NET-SNMP-004', 'SNMP Read-Write Access Hygiene Not Applicable (SNMP Disabled)'],
      ['NET-SNMP-005', 'SNMP Trap Security Not Applicable (SNMP Disabled)'],
    ] as const) {
      drafts.push({
        findingId: cid,
        moduleId: NET_SNMP_HARDENING_MODULE_ID,
        controlId: cid,
        title,
        severity: 'Informational',
        resultStatus: 'not_applicable',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `SNMP is disabled in configuration on ${devLabel}; control ${cid} is not applicable.`,
        riskAndImpact: 'No active SNMP attack surface is configured.',
        remediationGuidance: 'If SNMP monitoring is enabled in the future, enforce SNMPv3 AuthPriv (SHA-2 + AES) with strict source ACLs.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'CIS Network Device Benchmark — SNMP Hardening'],
      });
    }
    return drafts;
  }

  // NET-SNMP-001: SNMPv1 / SNMPv2c Deprecation & Default Community Indicators
  const legacyList = normalized.legacyBindings ?? [];
  const hasV1OrV2c =
    normalized.v1Enabled === true ||
    normalized.v2cEnabled === true ||
    legacyList.length > 0;
  const hasLegacyRw = legacyList.some((b) => b.accessMode === 'rw');
  const hasDefaultIndicator =
    normalized.defaultNameIndicatorDetected === true ||
    legacyList.some((b) => b.isDefaultNameIndicator === true);

  if (
    normalized.snmpEnabled === null &&
    normalized.v1Enabled === null &&
    normalized.v2cEnabled === null &&
    normalized.legacyBindings === null
  ) {
    drafts.push({
      findingId: 'NET-SNMP-001',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-001',
      title: 'SNMPv1 / SNMPv2c Status Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No snmpEnabled, v1Enabled, v2cEnabled, or legacyBindings metadata was supplied for ${devLabel}. Missing evidence is never treated as PASS.`,
      riskAndImpact: 'SNMPv1 and SNMPv2c transmit cleartext community strings without cryptographic authentication or encryption.',
      remediationGuidance: 'Include explicit SNMP version flags and redacted legacy binding metadata in modules.snmpConfig.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'CIS Network Device Benchmark — SNMP Hardening'],
    });
  } else if (hasV1OrV2c) {
    const reasons: string[] = [];
    if (normalized.v1Enabled === true) reasons.push('SNMPv1 enabled');
    if (normalized.v2cEnabled === true) reasons.push('SNMPv2c enabled');
    if (legacyList.length > 0) reasons.push(`${legacyList.length} legacy v1/v2c binding(s) configured`);
    if (hasLegacyRw) reasons.push('Read-Write (RW) legacy binding detected');
    if (hasDefaultIndicator) reasons.push('default community name indicator (e.g., public/private) detected');
    const isCritical = hasLegacyRw || hasDefaultIndicator;
    drafts.push({
      findingId: 'NET-SNMP-001',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-001',
      title: isCritical
        ? 'Legacy SNMPv1/v2c Active with Read-Write or Default Community Exposure'
        : 'Deprecated Cleartext SNMPv1/v2c Protocol Enabled',
      severity: isCritical ? 'Critical' : 'High',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Offline configuration on ${devLabel} reports legacy SNMP exposure: ${reasons.join('; ')}. Raw community strings are redacted and never stored. ${runtimeNote}`,
      riskAndImpact:
        'SNMPv1/v2c sends community strings in cleartext, allowing passive interception, full MIB reconnaissance, and—when RW is enabled—unauthorized device configuration modification.',
      remediationGuidance:
        'Remove all SNMPv1/v2c community configurations immediately and migrate monitoring exclusively to SNMPv3 AuthPriv (SHA-2 + AES) with strict source IP ACLs.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'CIS Network Device Benchmark — SNMP Hardening'],
    });
  } else {
    drafts.push({
      findingId: 'NET-SNMP-001',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-001',
      title: 'SNMPv1 and SNMPv2c Disabled in Configuration',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Configuration metadata for ${devLabel} confirms v1Enabled=false, v2cEnabled=false, and zero legacy SNMPv1/v2c bindings. ${runtimeNote}`,
      riskAndImpact: 'Eliminating SNMPv1/v2c prevents cleartext community-string exposure.',
      remediationGuidance: 'Continue preventing SNMPv1/v2c re-introduction via configuration drift checks.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'CIS Network Device Benchmark — SNMP Hardening'],
    });
  }

  // NET-SNMP-002: SNMPv3 AuthPriv & Strong Cryptographic Algorithms
  if (normalized.v3Enabled === false) {
    drafts.push({
      findingId: 'NET-SNMP-002',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-002',
      title: hasV1OrV2c
        ? 'SNMPv3 Not Enabled While Legacy SNMPv1/v2c Is Active'
        : 'SNMPv3 Disabled (No Active SNMPv3 Users)',
      severity: hasV1OrV2c ? 'High' : 'Informational',
      resultStatus: hasV1OrV2c ? 'fail' : 'not_applicable',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: hasV1OrV2c
        ? `SNMPv3 is disabled on ${devLabel} while legacy SNMPv1/v2c remains active.`
        : `SNMPv3 is disabled on ${devLabel}.`,
      riskAndImpact: 'Without SNMPv3 AuthPriv, monitoring traffic lacks authenticated integrity and payload confidentiality.',
      remediationGuidance: 'Enable SNMPv3 enforcing AuthPriv with SHA-256+ authentication and AES-128/AES-256 encryption.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'RFC 7860 SHA-2 for SNMPv3'],
    });
  } else if (normalized.v3Users === null || normalized.v3Users.length === 0) {
    drafts.push({
      findingId: 'NET-SNMP-002',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-002',
      title: 'SNMPv3 AuthPriv Security Level & Algorithms Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No SNMPv3 USM user records (v3Users) were included for ${devLabel}; AuthPriv level and SHA-2/AES algorithm strength cannot be verified.`,
      riskAndImpact: 'SNMPv3 configured with noAuthNoPriv, authNoPriv, MD5, or DES fails to protect management telemetry.',
      remediationGuidance: 'Export sanitized SNMPv3 user securityLevel, authAlgorithm, and privAlgorithm metadata in modules.snmpConfig.v3Users.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'RFC 7860 SHA-2 for SNMPv3'],
    });
  } else {
    const unauthOrWeakPriv: string[] = [];
    const authNoPrivOrSha1: string[] = [];
    const unknownCryptoUsers: string[] = [];

    for (const u of normalized.v3Users) {
      if (u.securityLevel === 'noAuthNoPriv') {
        unauthOrWeakPriv.push(`${u.username} (noAuthNoPriv)`);
        continue;
      }
      if (u.securityLevel === 'authNoPriv') {
        authNoPrivOrSha1.push(`${u.username} (authNoPriv — unencrypted)`);
        continue;
      }
      if (u.securityLevel === 'unknown') {
        unknownCryptoUsers.push(`${u.username} (securityLevel unknown)`);
        continue;
      }
      const authClass = isStrongSnmpv3Auth(u.authAlgorithm);
      const privClass = getSnmpv3PrivStrength(u.privAlgorithm, minSnmpv3AesKeyBits);
      if (authClass === 'weak' || privClass === 'weak') {
        unauthOrWeakPriv.push(
          `${u.username} (auth=${u.authAlgorithm ?? 'unknown'}, priv=${u.privAlgorithm ?? 'unknown'})`
        );
      } else if (authClass === 'legacy_sha1' || privClass === 'below_min_aes') {
        authNoPrivOrSha1.push(
          `${u.username} (auth=${u.authAlgorithm ?? 'unknown'}, priv=${u.privAlgorithm ?? 'unknown'})`
        );
      } else if (authClass === 'unknown' || privClass === 'unknown') {
        unknownCryptoUsers.push(
          `${u.username} (auth=${u.authAlgorithm ?? 'unknown'}, priv=${u.privAlgorithm ?? 'unknown'})`
        );
      }
    }

    if (unauthOrWeakPriv.length > 0) {
      drafts.push({
        findingId: 'NET-SNMP-002',
        moduleId: NET_SNMP_HARDENING_MODULE_ID,
        controlId: 'NET-SNMP-002',
        title: `Insecure SNMPv3 Security Level or Weak Cryptography on ${unauthOrWeakPriv.length} User(s)`,
        severity: 'High',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `SNMPv3 users on ${devLabel} permit noAuthNoPriv or weak MD5/DES/3DES algorithms: ${unauthOrWeakPriv.join('; ')}. ${runtimeNote}`,
        riskAndImpact:
          'SNMPv3 without authentication/encryption or using deprecated MD5/DES exposes credentials and device telemetry to tampering and decryption.',
        remediationGuidance: `Configure all SNMPv3 users with AuthPriv using SHA-256 (or SHA-384/SHA-512) authentication and AES-${minSnmpv3AesKeyBits}+ privacy encryption.`,
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'RFC 7860 SHA-2 for SNMPv3'],
      });
    } else if (authNoPrivOrSha1.length > 0) {
      drafts.push({
        findingId: 'NET-SNMP-002',
        moduleId: NET_SNMP_HARDENING_MODULE_ID,
        controlId: 'NET-SNMP-002',
        title: `SNMPv3 Unencrypted (authNoPriv) or Legacy SHA-1 / Sub-Baseline AES on ${authNoPrivOrSha1.length} User(s)`,
        severity: 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `SNMPv3 users on ${devLabel} do not meet SHA-2 + AES-${minSnmpv3AesKeyBits}+ AuthPriv baseline: ${authNoPrivOrSha1.join('; ')}. ${runtimeNote}`,
        riskAndImpact:
          'Unencrypted SNMPv3 (authNoPriv) exposes polled device inventory in cleartext, and SHA-1 authentication is deprecated for modern enterprise security.',
        remediationGuidance: `Upgrade affected SNMPv3 users to AuthPriv with SHA-256+ and AES-${minSnmpv3AesKeyBits}+ encryption.`,
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'RFC 7860 SHA-2 for SNMPv3'],
      });
    } else if (unknownCryptoUsers.length > 0) {
      drafts.push({
        findingId: 'NET-SNMP-002',
        moduleId: NET_SNMP_HARDENING_MODULE_ID,
        controlId: 'NET-SNMP-002',
        title: `SNMPv3 Algorithm Metadata Incomplete for ${unknownCryptoUsers.length} User(s)`,
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Incomplete SNMPv3 security metadata on ${devLabel}: ${unknownCryptoUsers.join('; ')}.`,
        riskAndImpact: 'Missing algorithm labels prevent verifying SHA-2 and AES enforcement.',
        remediationGuidance: 'Include explicit securityLevel, authAlgorithm, and privAlgorithm fields for every SNMPv3 user.',
        confidence: 'Low',
        evidenceQuality: 'partial',
        benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'RFC 7860 SHA-2 for SNMPv3'],
      });
    } else {
      drafts.push({
        findingId: 'NET-SNMP-002',
        moduleId: NET_SNMP_HARDENING_MODULE_ID,
        controlId: 'NET-SNMP-002',
        title: `All ${normalized.v3Users.length} SNMPv3 User(s) Enforce AuthPriv (SHA-2 + AES-${minSnmpv3AesKeyBits}+)`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `All ${normalized.v3Users.length} SNMPv3 USM user(s) on ${devLabel} enforce authPriv with SHA-2 authentication and AES-${minSnmpv3AesKeyBits}+ encryption. ${runtimeNote}`,
        riskAndImpact: 'SNMPv3 AuthPriv with modern SHA-2 and AES algorithms protects monitoring integrity and confidentiality.',
        remediationGuidance: 'Rotate SNMPv3 USM passphrases periodically outside the offline evidence pipeline.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'RFC 7860 SHA-2 for SNMPv3'],
      });
    }
  }

  // NET-SNMP-003: SNMP Source IP ACL / Polling Restrictions
  const wildcardSources = [
    ...normalized.allowedSourceCidrs.filter(isWildcardSource),
    ...legacyList.flatMap((b) =>
      b.allowedSourceCidrs.filter(isWildcardSource).map((c) => `${b.label}:${c}`)
    ),
  ];
  const unaclLegacy = legacyList.filter((b) => b.aclApplied === false);
  const unaclV3 = (normalized.v3Users ?? []).filter((u) => u.aclApplied === false);
  const anyAclVerifiedTrue =
    normalized.globalAclApplied === true ||
    (legacyList.length > 0 && legacyList.every((b) => b.aclApplied === true)) ||
    ((normalized.v3Users ?? []).length > 0 &&
      (normalized.v3Users ?? []).every((u) => u.aclApplied === true));

  if (
    normalized.globalAclApplied === null &&
    normalized.allowedSourceCidrs.length === 0 &&
    unaclLegacy.length === 0 &&
    unaclV3.length === 0 &&
    !anyAclVerifiedTrue
  ) {
    drafts.push({
      findingId: 'NET-SNMP-003',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-003',
      title: 'SNMP Source-IP ACL Restrictions Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No globalAclApplied, allowedSourceCidrs, or per-entry aclApplied fields were provided for ${devLabel}.`,
      riskAndImpact: 'Without source-IP ACLs, any reachable host can probe SNMP listeners and attempt brute-force or amplification abuse.',
      remediationGuidance: 'Include SNMP ACL bindings and permitted NMS poller CIDRs in modules.snmpConfig.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Network Device Benchmark — SNMP Access Control'],
    });
  } else if (
    normalized.globalAclApplied === false ||
    wildcardSources.length > 0 ||
    unaclLegacy.length > 0 ||
    unaclV3.length > 0
  ) {
    const issues: string[] = [];
    if (normalized.globalAclApplied === false) issues.push('global SNMP source ACL disabled');
    if (wildcardSources.length > 0) issues.push(`wildcard sources permitted (${wildcardSources.join(', ')})`);
    if (unaclLegacy.length > 0) issues.push(`${unaclLegacy.length} legacy binding(s) lack source ACL`);
    if (unaclV3.length > 0) issues.push(`${unaclV3.length} SNMPv3 user(s) lack source ACL`);
    drafts.push({
      findingId: 'NET-SNMP-003',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-003',
      title: 'SNMP Polling Lacks Strict Source-IP ACL Restrictions',
      severity: 'High',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `SNMP source-IP restrictions on ${devLabel} are deficient: ${issues.join('; ')}. ${runtimeNote}`,
      riskAndImpact:
        'Unrestricted SNMP listeners allow unauthorized internal or external hosts to enumerate device state or attack the SNMP daemon.',
      remediationGuidance:
        'Attach explicit source-IP ACLs permitting SNMP polling exclusively from designated management/NMS server IP addresses.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — SNMP Access Control'],
    });
  } else {
    drafts.push({
      findingId: 'NET-SNMP-003',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-003',
      title: `SNMP Access Restricted via Source-IP ACL (${normalized.allowedSourceCidrs.length} Scoped CIDR(s))`,
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `SNMP configuration on ${devLabel} applies source-IP ACL restrictions with zero wildcard entries. ${runtimeNote}`,
      riskAndImpact: 'Scoping SNMP access to dedicated NMS pollers limits management-plane exposure.',
      remediationGuidance: 'Review SNMP ACL entries whenever NMS server IPs change.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — SNMP Access Control'],
    });
  }

  // NET-SNMP-004: SNMP Read-Write Access Hygiene
  const rwV3Users = (normalized.v3Users ?? []).filter((u) => u.accessMode === 'rw');
  const rwLegacy = legacyList.filter((b) => b.accessMode === 'rw');
  const allAccessModesKnown =
    (legacyList.length > 0 || (normalized.v3Users ?? []).length > 0) &&
    legacyList.every((b) => b.accessMode !== 'unknown') &&
    (normalized.v3Users ?? []).every((u) => u.accessMode !== 'unknown');

  if (rwLegacy.length > 0 || rwV3Users.length > 0) {
    const details = [
      ...rwLegacy.map((b) => `legacy:${b.label} (RW)`),
      ...rwV3Users.map((u) => `v3:${u.username} (RW)`),
    ];
    drafts.push({
      findingId: 'NET-SNMP-004',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-004',
      title: `SNMP Read-Write (RW) Access Enabled (${details.length} Entry/Entries)`,
      severity: rwLegacy.length > 0 ? 'Critical' : 'High',
      resultStatus: 'fail',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Read-Write SNMP permissions are configured on ${devLabel}: ${details.join(', ')}.`,
      riskAndImpact:
        'SNMP Read-Write enables remote configuration modification, TFTP/SCP config exfiltration, and device takeover outside audited change-control workflows.',
      remediationGuidance:
        'Revoke SNMP Read-Write permissions and enforce strictly Read-Only (RO) MIB views for monitoring; perform configuration changes exclusively over audited SSH/NETCONF/RESTCONF.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — Disable SNMP Read-Write'],
    });
  } else if (!allAccessModesKnown) {
    drafts.push({
      findingId: 'NET-SNMP-004',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-004',
      title: 'SNMP Read-Only vs Read-Write Access Mode Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Access mode (RO/RW) metadata was missing or unknown for SNMP entries on ${devLabel}.`,
      riskAndImpact: 'Unverified SNMP write permissions could allow unauthorized configuration changes.',
      remediationGuidance: 'Include explicit accessMode (ro/rw) metadata for all SNMP users and legacy bindings.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['CIS Network Device Benchmark — Disable SNMP Read-Write'],
    });
  } else {
    drafts.push({
      findingId: 'NET-SNMP-004',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-004',
      title: 'SNMP Permissions Restricted to Read-Only (RO)',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `All inspected SNMP entries on ${devLabel} are restricted to Read-Only (RO) access with zero RW bindings.`,
      riskAndImpact: 'Restricting SNMP to Read-Only prevents MIB-driven configuration tampering.',
      remediationGuidance: 'Maintain Read-Only MIB views and audit SNMP group privileges periodically.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['CIS Network Device Benchmark — Disable SNMP Read-Write'],
    });
  }

  // NET-SNMP-005: SNMP Trap / Inform Target Security
  if (normalized.trapsEnabled === false && (normalized.trapTargets === null || normalized.trapTargets.length === 0)) {
    drafts.push({
      findingId: 'NET-SNMP-005',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-005',
      title: 'SNMP Traps Disabled in Configuration',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `SNMP trap emission is explicitly disabled on ${devLabel}.`,
      riskAndImpact: 'No insecure cleartext SNMPv1/v2c trap traffic is configured.',
      remediationGuidance: 'If SNMP alerts are needed, configure SNMPv3 AuthPriv informs/traps.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'CIS Network Device Benchmark — SNMP Traps'],
    });
  } else if (normalized.trapTargets === null) {
    drafts.push({
      findingId: 'NET-SNMP-005',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-005',
      title: 'SNMP Trap / Inform Security Posture Unverified',
      severity: 'Informational',
      resultStatus: 'insufficient_evidence',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `No trapTargets inventory or trapsEnabled=false flag was provided for ${devLabel}.`,
      riskAndImpact: 'Cleartext SNMPv1/v2c traps leak operational events and community strings across management networks.',
      remediationGuidance: 'Include trapTargets version and securityLevel metadata in modules.snmpConfig.',
      confidence: 'Low',
      evidenceQuality: 'partial',
      benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'CIS Network Device Benchmark — SNMP Traps'],
    });
  } else if (normalized.trapTargets.length === 0) {
    drafts.push({
      findingId: 'NET-SNMP-005',
      moduleId: NET_SNMP_HARDENING_MODULE_ID,
      controlId: 'NET-SNMP-005',
      title: 'No SNMP Trap Targets Configured',
      severity: 'Informational',
      resultStatus: 'pass',
      evidenceReferences: [evidenceId],
      evidenceSource,
      evidenceTimestamp,
      technicalExplanation: `Zero SNMP trap targets are configured on ${devLabel}.`,
      riskAndImpact: 'No cleartext SNMP trap destinations are configured.',
      remediationGuidance: 'Use Syslog over TLS or SNMPv3 AuthPriv traps for event forwarding.',
      confidence: 'High',
      evidenceQuality: 'verified',
      benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'CIS Network Device Benchmark — SNMP Traps'],
    });
  } else {
    const insecureTraps = normalized.trapTargets.filter(
      (t) => t.version === 'v1' || t.version === 'v2c' || (t.version === 'v3' && t.securityLevel !== 'authPriv')
    );
    const unknownTraps = normalized.trapTargets.filter(
      (t) => t.version === 'unknown' || (t.version === 'v3' && t.securityLevel === null)
    );
    if (insecureTraps.length > 0) {
      const details = insecureTraps
        .map((t) => `${t.host} (${t.version}${t.securityLevel ? `/${t.securityLevel}` : ''})`)
        .join(', ');
      drafts.push({
        findingId: 'NET-SNMP-005',
        moduleId: NET_SNMP_HARDENING_MODULE_ID,
        controlId: 'NET-SNMP-005',
        title: `Insecure SNMP Trap/Inform Target(s) Configured (${insecureTraps.length})`,
        severity: 'Medium',
        resultStatus: 'fail',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Trap target(s) on ${devLabel} use deprecated SNMPv1/v2c or non-AuthPriv SNMPv3: ${details}.`,
        riskAndImpact:
          'Cleartext or unauthenticated SNMP traps leak device status alerts and community strings and can be spoofed.',
        remediationGuidance:
          'Migrate all SNMP trap/inform destinations to SNMPv3 AuthPriv (SHA-2 + AES) or disable legacy trap receivers.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'CIS Network Device Benchmark — SNMP Traps'],
      });
    } else if (unknownTraps.length > 0) {
      drafts.push({
        findingId: 'NET-SNMP-005',
        moduleId: NET_SNMP_HARDENING_MODULE_ID,
        controlId: 'NET-SNMP-005',
        title: `SNMP Trap Protocol Metadata Incomplete (${unknownTraps.length} Target(s))`,
        severity: 'Informational',
        resultStatus: 'insufficient_evidence',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `Trap targets on ${devLabel} lacked complete version or SNMPv3 securityLevel metadata.`,
        riskAndImpact: 'Unverified trap transport security may leave alerts unencrypted.',
        remediationGuidance: 'Include explicit version and securityLevel fields for all trapTargets.',
        confidence: 'Low',
        evidenceQuality: 'partial',
        benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'CIS Network Device Benchmark — SNMP Traps'],
      });
    } else {
      drafts.push({
        findingId: 'NET-SNMP-005',
        moduleId: NET_SNMP_HARDENING_MODULE_ID,
        controlId: 'NET-SNMP-005',
        title: `All ${normalized.trapTargets.length} SNMP Trap Target(s) Use SNMPv3 AuthPriv`,
        severity: 'Informational',
        resultStatus: 'pass',
        evidenceReferences: [evidenceId],
        evidenceSource,
        evidenceTimestamp,
        technicalExplanation: `All ${normalized.trapTargets.length} configured SNMP trap/inform target(s) on ${devLabel} enforce SNMPv3 AuthPriv. ${runtimeNote}`,
        riskAndImpact: 'SNMPv3 AuthPriv protects outbound management alerts against interception and spoofing.',
        remediationGuidance: 'Verify trap reception on the NMS independently during monitoring checks.',
        confidence: 'High',
        evidenceQuality: 'verified',
        benchmarkMapping: ['RFC 3414 SNMPv3 USM', 'CIS Network Device Benchmark — SNMP Traps'],
      });
    }
  }

  return drafts;
}

export const netSnmpHardeningModule: ExecutableAssessmentModule = {
  id: NET_SNMP_HARDENING_MODULE_ID,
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
            evidenceId: NET_SNMP_CONFIG_EVIDENCE_ID,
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
            evidenceId: NET_SNMP_CONFIG_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const section = parsed.bundle.modules.snmpConfig;
    if (!section || typeof section !== 'object' || Array.isArray(section)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_SNMP_CONFIG_SECTION',
            stage: 'evidence_collection',
            message:
              'Network & Firewall offline bundle does not include the required modules.snmpConfig section.',
            evidenceId: NET_SNMP_CONFIG_EVIDENCE_ID,
            recoverable: true,
            timestamp: parsed.bundle.collectedAt,
          },
        ],
      };
    }

    const built = buildNetworkSectionEvidence({
      context,
      bundle: parsed.bundle,
      evidenceType: NET_SNMP_CONFIG_EVIDENCE_ID,
      sectionName: 'snmpConfig',
      sectionData: section as Record<string, unknown>,
    });

    return {
      evidence: [built.evidence],
      providedEvidenceSpecIds: [NET_SNMP_CONFIG_EVIDENCE_ID],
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
        missingRequiredEvidenceIds: [NET_SNMP_CONFIG_EVIDENCE_ID],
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
    const normalized = normalizeSnmpSection(section);

    const rawMinAes = Number(context.moduleSettings?.minSnmpv3AesKeyBits);
    const minSnmpv3AesKeyBits =
      Number.isFinite(rawMinAes) && (rawMinAes === 128 || rawMinAes === 192 || rawMinAes === 256)
        ? rawMinAes
        : 128;

    return evaluateSnmpHardeningChecks({
      normalized,
      device,
      scope,
      evidenceId: ev.evidenceId,
      evidenceSource: `offline_bundle:${content.schemaId}@${content.schemaVersion}`,
      evidenceTimestamp: ev.collectedAt,
      minSnmpv3AesKeyBits,
    });
  },
};
