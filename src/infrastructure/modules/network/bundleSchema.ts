import type {
  AssessmentCollectionError,
  AssessmentModuleExecutionContext,
  DetectedPlatformMetadata,
} from '../types.ts';
import type { InfrastructureEvidence, OfflineSnapshotInput } from '../../types.ts';
import { createInfrastructureEvidence } from '../../evidence.ts';
import {
  OfflineSnapshotValidationError,
  validateAndParseOfflineSnapshot,
  type ParsedOfflineSnapshot,
} from '../../transports/offlineSnapshotTransport.ts';

export const NETWORK_BUNDLE_SCHEMA_ID = 'sovaeye.network_firewall.offline_bundle';
export const NETWORK_BUNDLE_SCHEMA_VERSION = '1.0.0';
export const SUPPORTED_NETWORK_BUNDLE_SCHEMA_VERSIONS: ReadonlySet<string> = new Set([
  '1.0.0',
]);
export const DEFAULT_MAX_NETWORK_BUNDLE_AGE_HOURS = 168; // 7 days
export const MAX_NETWORK_COLLECTION_ERRORS = 200;
export const MAX_NETWORK_RULES = 500;
export const MAX_NETWORK_INTERFACES = 128;
export const MAX_NETWORK_ACLS = 128;
export const MAX_NETWORK_LOCAL_ACCOUNTS = 128;
export const MAX_NETWORK_AAA_SERVERS = 32;
export const MAX_NETWORK_SYSLOG_TARGETS = 32;
export const MAX_NETWORK_NTP_SERVERS = 32;
export const MAX_NETWORK_SNMP_ENTRIES = 64;
export const MAX_NETWORK_VPN_PROFILES = 64;
export const MAX_NETWORK_ROUTING_PEERS = 128;
export const MAX_NETWORK_SWITCHPORTS = 256;

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'schemaId',
  'schemaVersion',
  'collector',
  'collectedAt',
  'scope',
  'device',
  'collectionErrors',
  'modules',
]);

const ALLOWED_MODULE_SECTION_KEYS = new Set([
  // Stage 8G.1 implemented sections
  'mgmtPlane',
  'firewallRules',
  'aaaAuth',
  'syslogNtpConfig',
  // Stage 8G.2 implemented sections
  'snmpConfig',
  'vpnCrypto',
  'routingAuth',
  'l2Switchport',
]);

const ALLOWED_SCOPE_KEYS = new Set([
  'coverageLevel',
  'collectionMethod',
  'collectionSource',
  'singleDeviceSnapshot',
  'networkWideClaimSupported',
  'runtimeEnforcementVerified',
  'unsupportedAreas',
  'limitsApplied',
  'truncatedSections',
]);

const ALLOWED_DEVICE_KEYS = new Set([
  'deviceId',
  'hostname',
  'managementAddress',
  'vendor',
  'platform',
  'deviceRole',
  'osVersion',
  'model',
  'site',
  'haRole',
  'vdomOrVsys',
]);

export type NetworkCoverageLevel =
  | 'single_device_config'
  | 'ha_pair_config'
  | 'partial_device_config';

export type NetworkVendorId =
  | 'palo_alto'
  | 'fortinet'
  | 'cisco_ios_xe'
  | 'cisco_nx_os'
  | 'cisco_asa'
  | 'juniper_junos'
  | 'checkpoint'
  | 'generic_network'
  | 'unknown';

export type NetworkDeviceRole =
  | 'perimeter_firewall'
  | 'internal_firewall'
  | 'core_router'
  | 'edge_router'
  | 'distribution_switch'
  | 'access_switch'
  | 'vpn_gateway'
  | 'unknown';

export interface NetworkBundleCollectionErrorRecord {
  readonly section: string;
  readonly item: string;
  readonly code: string;
  readonly message: string;
}

export interface NetworkBundleScopeMetadata {
  readonly coverageLevel: NetworkCoverageLevel;
  readonly collectionMethod: string;
  readonly collectionSource: string;
  readonly singleDeviceSnapshot: boolean;
  readonly networkWideClaimSupported: boolean;
  readonly runtimeEnforcementVerified: boolean;
  readonly unsupportedAreas: readonly string[];
  readonly limitsApplied: {
    readonly maxRules: number;
    readonly maxRecordsPerCategory: number;
    readonly maxOutputBytes: number;
    readonly maxRuntimeSeconds: number;
  };
  readonly truncatedSections: readonly string[];
}

export interface NetworkDeviceMetadata {
  readonly deviceId: string;
  readonly hostname: string;
  readonly managementAddress: string | null;
  readonly vendor: NetworkVendorId;
  readonly vendorDisplayName: string;
  readonly platform: string;
  readonly deviceRole: NetworkDeviceRole;
  readonly osVersion: string | null;
  readonly model: string | null;
  readonly site: string | null;
  readonly haRole: string | null;
  readonly vdomOrVsys: string | null;
}

export interface NetworkPlatformSupportEvaluation {
  readonly supported: boolean;
  readonly vendorDisplayName: string;
  readonly note: string;
}

export interface ValidatedNetworkBundleEnvelope {
  readonly parsedSnapshot: ParsedOfflineSnapshot;
  readonly schemaId: string;
  readonly schemaVersion: string;
  readonly collectorName: string;
  readonly collectorVersion: string;
  readonly collectedAt: string;
  readonly stale: boolean;
  readonly ageHours: number;
  readonly scope: NetworkBundleScopeMetadata;
  readonly device: NetworkDeviceMetadata;
  readonly platformSupport: NetworkPlatformSupportEvaluation;
  readonly platformMetadata: DetectedPlatformMetadata;
  readonly bundleCollectionErrors: readonly NetworkBundleCollectionErrorRecord[];
  readonly modules: Record<string, unknown>;
  readonly secretLeakDetected: boolean;
}

export interface NetworkBundleValidationSummary {
  readonly valid: boolean;
  readonly code: string;
  readonly message: string;
  readonly errors: readonly string[];
  readonly schemaId?: string;
  readonly schemaVersion?: string;
  readonly sanitizedFilename?: string;
  readonly byteLength?: number;
  readonly sha256?: string;
  readonly collectedAt?: string;
  readonly stale?: boolean;
  readonly platformMetadata?: DetectedPlatformMetadata;
  readonly scope?: NetworkBundleScopeMetadata;
  readonly device?: {
    readonly hostname: string;
    readonly managementAddress: string | null;
    readonly vendor: NetworkVendorId;
    readonly vendorDisplayName: string;
    readonly platform: string;
    readonly deviceRole: NetworkDeviceRole;
    readonly osVersion: string | null;
  };
  readonly availableSections?: readonly string[];
  readonly collectionErrorCount?: number;
  readonly secretLeakRedacted?: boolean;
}

const KNOWN_VENDOR_DISPLAY: ReadonlyMap<NetworkVendorId, { name: string; supported: boolean }> =
  new Map([
    ['palo_alto', { name: 'Palo Alto Networks PAN-OS', supported: true }],
    ['fortinet', { name: 'Fortinet FortiOS', supported: true }],
    ['cisco_ios_xe', { name: 'Cisco IOS-XE', supported: true }],
    ['cisco_nx_os', { name: 'Cisco NX-OS', supported: true }],
    ['cisco_asa', { name: 'Cisco ASA / FTD', supported: true }],
    ['juniper_junos', { name: 'Juniper Junos / SRX', supported: true }],
    ['checkpoint', { name: 'Check Point Gaia', supported: true }],
    ['generic_network', { name: 'Normalized Network Appliance', supported: true }],
    ['unknown', { name: 'Unrecognized Network Platform', supported: false }],
  ]);

const VALID_COVERAGE_LEVELS = new Set<NetworkCoverageLevel>([
  'single_device_config',
  'ha_pair_config',
  'partial_device_config',
]);

const VALID_DEVICE_ROLES = new Set<NetworkDeviceRole>([
  'perimeter_firewall',
  'internal_firewall',
  'core_router',
  'edge_router',
  'distribution_switch',
  'access_switch',
  'vpn_gateway',
  'unknown',
]);

// Patterns that must NEVER be retained from untrusted network/firewall bundles
const NETWORK_SECRET_LEAK_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b(?:https?|ssh|ftp|sftp|ldaps?):\/\/[^/\s:@]+:[^/\s@]+@/gi,
  /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  /\bBearer\s+[A-Za-z0-9\-._~+/=]{12,}/gi,
  /\bBasic\s+(?!(?:authentication|credentials?|settings?|configuration|hardening|posture|disabled|enabled|digest)\b)[A-Za-z0-9+/=]{12,}/gi,
  /\b(?:snmp-server\s+community|community)\s+(?!\[REDACTED)[A-Za-z0-9_@!#$%^&*.-]{3,64}\s+(?:RO|RW|view|access)\b/gi,
  /\bsnmp-server\s+user\b[^\r\n]*\b(?:auth\s+(?:md5|sha|sha-256|sha256|sha-384|sha-512)\s+|priv\s+(?:des|3des|aes\d*)\s+)(?!\[REDACTED)[^\s"',;]+/gi,
  /\b(?:tacacs-server|radius-server)\s+key\s+(?:[07]\s+)?[^\s"',;]+/gi,
  /\b(?:enable\s+(?:secret|password))\s+(?:[05789]\s+)?[^\s"',;]+/gi,
  /\b(?:pre-shared-key|psksecret|shared-secret|crypto\s+isakmp\s+key|ntp\s+authentication-key\s+\d+\s+(?:md5|sha1|sha256))\s+(?!\[REDACTED)[^\s"',;]+/gi,
  /\b(?:neighbor\s+[0-9a-fA-F.:]+\s+password|ip\s+ospf\s+(?:message-digest-key\s+\d+\s+md5|authentication-key)|key-string)\s+(?:[07]\s+)?(?!\[REDACTED)[^\s"',;]+/gi,
  /\$[15689]\$[A-Za-z0-9./$]{12,}/g, // MD5/SHA/PBKDF2/scrypt password hashes
  /\btype\s*7\s+[0-9a-fA-F]{10,}\b/gi,
];

const SAFE_NETWORK_METADATA_KEYS = new Set([
  'passwordHashAlgorithm',
  'enableSecretConfigured',
  'enableSecretAlgorithm',
  'servicePasswordEncryptionEnabled',
  'sharedKeyConfigured',
  'ntpAuthenticationEnabled',
  'sshWeakCiphersOrKex',
]);

const NETWORK_FORBIDDEN_SECRET_KEY_PATTERN =
  /(secret|password|passwd|passphrase|pwd|token|private[_-]?key|shared[_-]?key|tacacs.*key|radius.*key|ntp.*key|auth[_-]?key|api[_-]?key|ssl[_-]?key|key[_-]?material|psk|community|credential|bearer|cookie)/i;

export function scrubNetworkSensitiveContent(text: string): {
  scrubbed: string;
  leaked: boolean;
} {
  let leaked = false;
  let result = text;
  for (const pattern of NETWORK_SECRET_LEAK_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(result)) {
      leaked = true;
      pattern.lastIndex = 0;
      result = result.replace(pattern, '[REDACTED_SENSITIVE_MATERIAL]');
    }
  }
  return { scrubbed: result, leaked };
}

export function scrubObjectForNetworkSecrets(
  value: unknown,
  depth = 0
): { value: unknown; leaked: boolean } {
  if (depth > 16 || value === null || value === undefined) {
    return { value, leaked: false };
  }
  if (typeof value === 'string') {
    const res = scrubNetworkSensitiveContent(value);
    return { value: res.scrubbed, leaked: res.leaked };
  }
  if (Array.isArray(value)) {
    let leaked = false;
    const out = value.map((item) => {
      const r = scrubObjectForNetworkSecrets(item, depth + 1);
      if (r.leaked) leaked = true;
      return r.value;
    });
    return { value: out, leaked };
  }
  if (typeof value === 'object') {
    let leaked = false;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      if (!SAFE_NETWORK_METADATA_KEYS.has(k) && NETWORK_FORBIDDEN_SECRET_KEY_PATTERN.test(k)) {
        leaked = true;
        out[k] = '[REDACTED_SENSITIVE_MATERIAL]';
        continue;
      }
      const r = scrubObjectForNetworkSecrets(v, depth + 1);
      if (r.leaked) leaked = true;
      out[k] = r.value;
    }
    return { value: out, leaked };
  }
  return { value, leaked: false };
}

function asNullableString(v: unknown, maxLen = 160): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asNullableNonNegInt(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return null;
  return Math.floor(v);
}

export function normalizeNetworkVendor(raw: unknown): NetworkVendorId {
  if (typeof raw !== 'string') return 'unknown';
  const v = raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (v === 'palo_alto' || v === 'pan_os' || v === 'panos' || v === 'paloalto') return 'palo_alto';
  if (v === 'fortinet' || v === 'fortios' || v === 'fortigate') return 'fortinet';
  if (v === 'cisco_ios_xe' || v === 'ios_xe' || v === 'iosxe' || v === 'cisco_ios') {
    return 'cisco_ios_xe';
  }
  if (v === 'cisco_nx_os' || v === 'nx_os' || v === 'nxos') return 'cisco_nx_os';
  if (v === 'cisco_asa' || v === 'asa' || v === 'cisco_ftd' || v === 'ftd') return 'cisco_asa';
  if (v === 'juniper_junos' || v === 'junos' || v === 'juniper' || v === 'juniper_srx') {
    return 'juniper_junos';
  }
  if (v === 'checkpoint' || v === 'check_point' || v === 'gaia') return 'checkpoint';
  if (v === 'generic_network' || v === 'generic' || v === 'normalized') return 'generic_network';
  return 'unknown';
}

export function normalizeDeviceRole(raw: unknown): NetworkDeviceRole {
  if (typeof raw !== 'string') return 'unknown';
  const v = raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (VALID_DEVICE_ROLES.has(v as NetworkDeviceRole)) {
    return v as NetworkDeviceRole;
  }
  if (v === 'firewall' || v === 'ngfw') return 'perimeter_firewall';
  if (v === 'router') return 'core_router';
  if (v === 'switch') return 'distribution_switch';
  return 'unknown';
}

export function evaluateNetworkPlatformSupport(
  device: NetworkDeviceMetadata
): NetworkPlatformSupportEvaluation {
  const entry = KNOWN_VENDOR_DISPLAY.get(device.vendor);
  if (!entry || !entry.supported) {
    return {
      supported: false,
      vendorDisplayName: device.platform || 'Unrecognized Network Platform',
      note: `Network vendor '${device.vendor}' is not in the recognized normalized vendor table; posture checks will run only on explicitly provided normalized fields without fabricating compliance or CVE status.`,
    };
  }
  return {
    supported: true,
    vendorDisplayName: entry.name,
    note: `Normalized offline configuration evidence for ${entry.name}${device.osVersion ? ` (${device.osVersion})` : ''}. Offline configuration analysis never proves live runtime packet enforcement or CVE status from version strings alone.`,
  };
}

/**
 * Checks whether the bundle's device identity matches the authorized assessment target scope.
 * Enforces explicit device scope binding so an operator cannot accidentally evaluate
 * firewall A's offline bundle under an authorization scoped solely to firewall B.
 */
export function checkNetworkDeviceScopeMatch(
  bundle: ValidatedNetworkBundleEnvelope,
  targetHost: string
): { readonly matches: boolean; readonly reason?: string } {
  const normalizedTarget = targetHost.trim().toLowerCase();
  if (!normalizedTarget) {
    return { matches: false, reason: 'Target device scope is empty.' };
  }

  const candidates = new Set<string>();
  const addCandidate = (value: string | null | undefined) => {
    if (!value) return;
    const lower = value.trim().toLowerCase();
    if (!lower) return;
    candidates.add(lower);
    const shortName = lower.split('.')[0];
    if (shortName && shortName.length >= 2) candidates.add(shortName);
  };

  addCandidate(bundle.device.hostname);
  addCandidate(bundle.device.deviceId);
  addCandidate(bundle.device.managementAddress);

  const targetShort = normalizedTarget.split('.')[0];
  if (candidates.has(normalizedTarget) || (targetShort && candidates.has(targetShort))) {
    return { matches: true };
  }

  return {
    matches: false,
    reason: `Offline bundle device '${bundle.device.hostname}'${bundle.device.managementAddress ? ` (${bundle.device.managementAddress})` : ''} does not match authorized target scope '${targetHost}'.`,
  };
}

export type NetworkBundleParseResult =
  | { readonly ok: true; readonly bundle: ValidatedNetworkBundleEnvelope }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
      readonly errors: readonly string[];
    };

export function parseAndValidateNetworkOfflineBundle(
  snapshot: OfflineSnapshotInput | undefined,
  options: { readonly now?: Date; readonly maxBundleAgeHours?: number } = {}
): NetworkBundleParseResult {
  if (!snapshot || typeof snapshot.rawContent !== 'string' || !snapshot.rawContent.trim()) {
    return {
      ok: false,
      code: 'MISSING_OFFLINE_BUNDLE',
      message: 'A Network & Firewall offline evidence bundle JSON payload is required.',
      errors: ['No offline snapshot payload was provided.'],
    };
  }

  let parsedSnapshot: ParsedOfflineSnapshot;
  try {
    parsedSnapshot = validateAndParseOfflineSnapshot(snapshot);
  } catch (err) {
    if (err instanceof OfflineSnapshotValidationError) {
      return {
        ok: false,
        code: err.code,
        message: err.message,
        errors: [err.message],
      };
    }
    return {
      ok: false,
      code: 'INVALID_OFFLINE_SNAPSHOT',
      message: 'Failed to validate Network & Firewall offline snapshot payload.',
      errors: ['Malformed or unreadable offline snapshot payload.'],
    };
  }

  if (parsedSnapshot.format !== 'json') {
    return {
      ok: false,
      code: 'UNSUPPORTED_NETWORK_BUNDLE_FORMAT',
      message: `Network & Firewall offline assessment requires JSON format (received '${parsedSnapshot.format}').`,
      errors: [
        'Provide a normalized JSON bundle conforming to sovaeye.network_firewall.offline_bundle v1.0.0.',
      ],
    };
  }

  const rawData = parsedSnapshot.structuredData;
  if (!rawData || typeof rawData !== 'object' || Array.isArray(rawData)) {
    return {
      ok: false,
      code: 'INVALID_NETWORK_BUNDLE_STRUCTURE',
      message: 'Network & Firewall offline bundle root must be a JSON object.',
      errors: ['Bundle root is not a JSON object.'],
    };
  }

  const scrubbed = scrubObjectForNetworkSecrets(rawData);
  const data = scrubbed.value as Record<string, unknown>;
  const errors: string[] = [];

  // Cross-platform bundle rejection
  const schemaId = typeof data.schemaId === 'string' ? data.schemaId.trim() : '';
  if (schemaId && schemaId !== NETWORK_BUNDLE_SCHEMA_ID) {
    return {
      ok: false,
      code: 'CROSS_PLATFORM_BUNDLE_REJECTED',
      message: `Bundle schemaId '${schemaId}' is not a Network & Firewall bundle. Expected '${NETWORK_BUNDLE_SCHEMA_ID}'.`,
      errors: [
        `Unsupported bundle schemaId '${schemaId}'. Expected '${NETWORK_BUNDLE_SCHEMA_ID}'.`,
      ],
    };
  }

  const unknownTopKeys = Object.keys(data).filter((k) => !ALLOWED_TOP_LEVEL_KEYS.has(k));
  if (unknownTopKeys.length > 0) {
    errors.push(
      `Unexpected top-level property(ies) in Network & Firewall bundle: ${unknownTopKeys.join(', ')}.`
    );
  }

  if (schemaId !== NETWORK_BUNDLE_SCHEMA_ID) {
    errors.push(
      `Unsupported bundle schemaId '${schemaId || '(missing)'}'. Expected '${NETWORK_BUNDLE_SCHEMA_ID}'.`
    );
  }

  const schemaVersion = typeof data.schemaVersion === 'string' ? data.schemaVersion.trim() : '';
  if (!SUPPORTED_NETWORK_BUNDLE_SCHEMA_VERSIONS.has(schemaVersion)) {
    errors.push(
      `Unsupported Network & Firewall bundle schemaVersion '${schemaVersion || '(missing)'}'. Supported version(s): ${Array.from(SUPPORTED_NETWORK_BUNDLE_SCHEMA_VERSIONS).join(', ')}.`
    );
  }

  const rawCollector = data.collector as Record<string, unknown> | undefined;
  if (!rawCollector || typeof rawCollector !== 'object' || Array.isArray(rawCollector)) {
    errors.push('collector metadata object is required.');
  } else {
    if (typeof rawCollector.name !== 'string' || !rawCollector.name.trim()) {
      errors.push('collector.name must be a non-empty string.');
    }
    if (typeof rawCollector.version !== 'string' || !rawCollector.version.trim()) {
      errors.push('collector.version must be a non-empty string.');
    }
    if (rawCollector.readOnly !== true) {
      errors.push('collector.readOnly must explicitly be true.');
    }
  }

  const collectedAtRaw = typeof data.collectedAt === 'string' ? data.collectedAt.trim() : '';
  const collectedDate = collectedAtRaw ? new Date(collectedAtRaw) : new Date(NaN);
  const now = options.now ?? new Date();
  if (!collectedAtRaw || Number.isNaN(collectedDate.getTime())) {
    errors.push('collectedAt must be a valid ISO-8601 timestamp.');
  } else if (collectedDate.getTime() - now.getTime() > 5 * 60 * 1000) {
    errors.push('collectedAt timestamp cannot be in the future.');
  }

  const rawScope = data.scope as Record<string, unknown> | undefined;
  if (!rawScope || typeof rawScope !== 'object' || Array.isArray(rawScope)) {
    errors.push(
      'scope metadata object is required to declare single-device or HA-pair assessment boundaries.'
    );
  } else {
    const badScopeKeys = Object.keys(rawScope).filter((k) => !ALLOWED_SCOPE_KEYS.has(k));
    if (badScopeKeys.length > 0) {
      errors.push(`Unexpected scope property(ies): ${badScopeKeys.join(', ')}.`);
    }
    const cov = typeof rawScope.coverageLevel === 'string' ? rawScope.coverageLevel.trim() : '';
    if (!VALID_COVERAGE_LEVELS.has(cov as NetworkCoverageLevel)) {
      errors.push(
        `scope.coverageLevel must be one of: ${Array.from(VALID_COVERAGE_LEVELS).join(', ')}.`
      );
    }
    if (rawScope.networkWideClaimSupported === true) {
      errors.push(
        'Offline single-device or HA-pair configuration bundles cannot claim networkWideClaimSupported=true.'
      );
    }
  }

  const rawDevice = data.device as Record<string, unknown> | undefined;
  if (!rawDevice || typeof rawDevice !== 'object' || Array.isArray(rawDevice)) {
    errors.push('device metadata object is required.');
  } else {
    const badDeviceKeys = Object.keys(rawDevice).filter((k) => !ALLOWED_DEVICE_KEYS.has(k));
    if (badDeviceKeys.length > 0) {
      errors.push(`Unexpected device property(ies): ${badDeviceKeys.join(', ')}.`);
    }
    if (typeof rawDevice.hostname !== 'string' || !rawDevice.hostname.trim()) {
      errors.push('device.hostname must be a non-empty string.');
    }
    if (typeof rawDevice.vendor !== 'string' || !rawDevice.vendor.trim()) {
      errors.push('device.vendor must be a non-empty string.');
    }
  }

  const rawModules = data.modules as Record<string, unknown> | undefined;
  if (!rawModules || typeof rawModules !== 'object' || Array.isArray(rawModules)) {
    errors.push('modules object containing Network & Firewall evidence sections is required.');
  } else {
    const unknownSections = Object.keys(rawModules).filter(
      (k) => !ALLOWED_MODULE_SECTION_KEYS.has(k)
    );
    if (unknownSections.length > 0) {
      errors.push(
        `Unexpected Network & Firewall module section(s): ${unknownSections.join(', ')}.`
      );
    }
  }

  if (errors.length > 0) {
    return {
      ok: false,
      code: 'INVALID_NETWORK_BUNDLE_SCHEMA',
      message: `Network & Firewall offline evidence bundle failed schema validation (${errors.length} issue(s)).`,
      errors,
    };
  }

  const scopeRec = rawScope as Record<string, unknown>;
  const deviceRec = rawDevice as Record<string, unknown>;
  const rawLimits =
    scopeRec.limitsApplied && typeof scopeRec.limitsApplied === 'object'
      ? (scopeRec.limitsApplied as Record<string, unknown>)
      : {};

  const vendor = normalizeNetworkVendor(deviceRec.vendor);
  const vendorEntry = KNOWN_VENDOR_DISPLAY.get(vendor);
  const hostname = String(deviceRec.hostname).trim().slice(0, 128);
  const platform =
    asNullableString(deviceRec.platform, 96) ?? vendorEntry?.name ?? 'Network Device';

  const device: NetworkDeviceMetadata = {
    deviceId: asNullableString(deviceRec.deviceId, 96) ?? `net-${hostname.toLowerCase()}`,
    hostname,
    managementAddress: asNullableString(deviceRec.managementAddress, 64),
    vendor,
    vendorDisplayName: vendorEntry?.name ?? 'Unrecognized Network Platform',
    platform,
    deviceRole: normalizeDeviceRole(deviceRec.deviceRole),
    osVersion: asNullableString(deviceRec.osVersion, 64),
    model: asNullableString(deviceRec.model, 64),
    site: asNullableString(deviceRec.site, 64),
    haRole: asNullableString(deviceRec.haRole, 32),
    vdomOrVsys: asNullableString(deviceRec.vdomOrVsys, 64),
  };

  const coverageLevel = String(scopeRec.coverageLevel).trim() as NetworkCoverageLevel;
  const scope: NetworkBundleScopeMetadata = {
    coverageLevel,
    collectionMethod:
      asNullableString(scopeRec.collectionMethod, 96) ?? 'offline_config_export',
    collectionSource: asNullableString(scopeRec.collectionSource, 128) ?? 'offline_bundle',
    singleDeviceSnapshot:
      typeof scopeRec.singleDeviceSnapshot === 'boolean'
        ? scopeRec.singleDeviceSnapshot
        : coverageLevel !== 'ha_pair_config',
    networkWideClaimSupported: false,
    runtimeEnforcementVerified: scopeRec.runtimeEnforcementVerified === true,
    unsupportedAreas: Array.isArray(scopeRec.unsupportedAreas)
      ? scopeRec.unsupportedAreas
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .slice(0, 40)
          .map((s) => s.trim().slice(0, 96))
      : [],
    limitsApplied: {
      maxRules: asNullableNonNegInt(rawLimits.maxRules) ?? MAX_NETWORK_RULES,
      maxRecordsPerCategory: asNullableNonNegInt(rawLimits.maxRecordsPerCategory) ?? 200,
      maxOutputBytes: asNullableNonNegInt(rawLimits.maxOutputBytes) ?? 491520,
      maxRuntimeSeconds: asNullableNonNegInt(rawLimits.maxRuntimeSeconds) ?? 60,
    },
    truncatedSections: Array.isArray(scopeRec.truncatedSections)
      ? scopeRec.truncatedSections
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .slice(0, 30)
          .map((s) => s.trim().slice(0, 64))
      : [],
  };

  const platformSupport = evaluateNetworkPlatformSupport(device);
  const ageHours = Math.max(0, (now.getTime() - collectedDate.getTime()) / (1000 * 60 * 60));
  const maxAge = options.maxBundleAgeHours ?? DEFAULT_MAX_NETWORK_BUNDLE_AGE_HOURS;
  const stale = ageHours > maxAge;

  const bundleCollectionErrors: NetworkBundleCollectionErrorRecord[] = Array.isArray(
    data.collectionErrors
  )
    ? data.collectionErrors
        .slice(0, MAX_NETWORK_COLLECTION_ERRORS)
        .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object'))
        .map((e) => ({
          section: String(e.section ?? 'general').trim().slice(0, 64),
          item: String(e.item ?? 'unknown').trim().slice(0, 128),
          code: String(e.code ?? 'COLLECTION_ERROR').trim().slice(0, 64),
          message: String(e.message ?? 'Collection error recorded by offline normalizer.')
            .trim()
            .slice(0, 300),
        }))
    : [];

  const platformMetadata: DetectedPlatformMetadata = {
    distribution: `${device.vendorDisplayName}${device.osVersion ? ` ${device.osVersion}` : ''} (${device.deviceRole})`,
    distributionId: device.vendor,
    distributionVersion: device.osVersion ?? 'Unknown',
    kernelVersion: device.model ? `Model ${device.model}` : 'Offline Config Export',
    architecture: 'network_appliance',
    hostIdentifier: device.hostname,
    supportedDistribution: platformSupport.supported,
    supportNote: platformSupport.note,
  };

  return {
    ok: true,
    bundle: {
      parsedSnapshot,
      schemaId,
      schemaVersion,
      collectorName: String((rawCollector as Record<string, unknown>).name).trim(),
      collectorVersion: String((rawCollector as Record<string, unknown>).version).trim(),
      collectedAt: collectedDate.toISOString(),
      stale,
      ageHours: Math.round(ageHours * 10) / 10,
      scope,
      device,
      platformSupport,
      platformMetadata,
      bundleCollectionErrors,
      modules: rawModules as Record<string, unknown>,
      secretLeakDetected: scrubbed.leaked,
    },
  };
}

export function summarizeNetworkOfflineBundleValidation(
  snapshot: OfflineSnapshotInput | undefined
): NetworkBundleValidationSummary {
  const res = parseAndValidateNetworkOfflineBundle(snapshot);
  if (!res.ok) {
    return {
      valid: false,
      code: res.code,
      message: res.message,
      errors: res.errors,
    };
  }
  const b = res.bundle;
  const availableSections = Object.keys(b.modules).filter(
    (k) => b.modules[k] && typeof b.modules[k] === 'object'
  );
  return {
    valid: true,
    code: 'NETWORK_BUNDLE_VALIDATED',
    message: `Validated ${b.schemaId}@${b.schemaVersion} (${b.device.vendorDisplayName} · ${b.device.hostname}, ${availableSections.length} section(s)).`,
    errors: [],
    schemaId: b.schemaId,
    schemaVersion: b.schemaVersion,
    sanitizedFilename: b.parsedSnapshot.sanitizedFilename,
    byteLength: b.parsedSnapshot.byteLength,
    sha256: b.parsedSnapshot.sha256,
    collectedAt: b.collectedAt,
    stale: b.stale,
    platformMetadata: b.platformMetadata,
    scope: b.scope,
    device: {
      hostname: b.device.hostname,
      managementAddress: b.device.managementAddress,
      vendor: b.device.vendor,
      vendorDisplayName: b.device.vendorDisplayName,
      platform: b.device.platform,
      deviceRole: b.device.deviceRole,
      osVersion: b.device.osVersion,
    },
    availableSections,
    collectionErrorCount: b.bundleCollectionErrors.length,
    secretLeakRedacted: b.secretLeakDetected,
  };
}

export function buildNetworkSectionEvidence(params: {
  readonly context: AssessmentModuleExecutionContext;
  readonly bundle: ValidatedNetworkBundleEnvelope;
  readonly evidenceType: string;
  readonly sectionName: string;
  readonly sectionData: Record<string, unknown>;
}): {
  readonly evidence: InfrastructureEvidence;
  readonly collectionErrors: AssessmentCollectionError[];
} {
  const knownSecrets = params.context.credentialSecret?.secretValue
    ? [params.context.credentialSecret.secretValue]
    : [];

  const relevantErrors: AssessmentCollectionError[] = params.bundle.bundleCollectionErrors
    .filter(
      (e) =>
        e.section === params.sectionName ||
        e.section === 'device' ||
        e.section === 'general'
    )
    .map((e) => ({
      code: e.code,
      stage: 'evidence_collection',
      message: `[${e.item}] ${e.message}`,
      evidenceId: params.evidenceType,
      recoverable: true,
      timestamp: params.bundle.collectedAt,
    }));

  if (params.bundle.secretLeakDetected) {
    relevantErrors.push({
      code: 'SENSITIVE_MATERIAL_REDACTED',
      stage: 'evidence_validation',
      message:
        'Potential secret or prohibited credential material (password, hash, enable secret, TACACS+/RADIUS key, SNMP community, VPN PSK, NTP key, API token, or private key) was detected in the imported Network & Firewall bundle and automatically redacted before evaluation.',
      evidenceId: params.evidenceType,
      recoverable: true,
      timestamp: new Date().toISOString(),
    });
  }

  const evidence = createInfrastructureEvidence({
    assetId: params.context.asset.id,
    adapterId: params.context.profile.adapterId || 'offline_evidence_bundle',
    collectionMethod: 'offline_snapshot',
    sourceType: 'offline_snapshot',
    evidenceType: params.evidenceType,
    collectedAt: params.bundle.collectedAt,
    content: {
      schemaId: params.bundle.schemaId,
      schemaVersion: params.bundle.schemaVersion,
      collectorName: params.bundle.collectorName,
      collectorVersion: params.bundle.collectorVersion,
      stale: params.bundle.stale,
      ageHours: params.bundle.ageHours,
      scope: params.bundle.scope,
      device: params.bundle.device,
      platformSupport: params.bundle.platformSupport,
      platformMetadata: params.bundle.platformMetadata,
      section: params.sectionData,
      bundleErrors: params.bundle.bundleCollectionErrors.filter(
        (e) =>
          e.section === params.sectionName ||
          e.section === 'device' ||
          e.section === 'general'
      ),
    },
    sourceMetadata: {
      filename: params.bundle.parsedSnapshot.sanitizedFilename,
      rawSha256: params.bundle.parsedSnapshot.sha256,
      rawByteLength: params.bundle.parsedSnapshot.byteLength,
      sourceLabel: params.bundle.parsedSnapshot.sourceLabel,
    },
    knownSecretsToScrub: knownSecrets,
  });

  return { evidence, collectionErrors: relevantErrors };
}
