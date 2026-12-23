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

export const VMWARE_BUNDLE_SCHEMA_ID = 'sovaeye.vmware.offline_bundle';
export const VMWARE_BUNDLE_SCHEMA_VERSION = '1.0.0';
export const SUPPORTED_VMWARE_BUNDLE_SCHEMA_VERSIONS: ReadonlySet<string> = new Set([
  '1.0.0',
]);
export const DEFAULT_MAX_VMWARE_BUNDLE_AGE_HOURS = 168; // 7 days
export const MAX_VMWARE_HOSTS_IN_BUNDLE = 100;

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'schemaId',
  'schemaVersion',
  'collector',
  'collectedAt',
  'scope',
  'vcenter',
  'esxiHosts',
  'collectionErrors',
  'modules',
]);

const ALLOWED_MODULE_SECTION_KEYS = new Set([
  // Stage 8F.1 implemented sections
  'esxiHostAccess',
  'vcenterRbacSso',
  'tlsCertificates',
  // Stage 8F.2 implemented sections
  'esxiIntegrity',
  'vswitchPolicies',
  'syslogNtpPatch',
]);

const ALLOWED_SCOPE_KEYS = new Set([
  'coverageLevel',
  'collectionMethod',
  'collectionSource',
  'includesVcenter',
  'singleHostSnapshot',
  'vcenterWideClaimSupported',
  'esxiHostCountCollected',
  'totalEsxiHostsInInventory',
  'unsupportedAreas',
  'limitsApplied',
  'truncatedSections',
]);

const ALLOWED_VCENTER_KEYS = new Set([
  'present',
  'instanceId',
  'hostname',
  'productName',
  'version',
  'build',
  'apiVersion',
  'applianceOsVersion',
  'ssoDomain',
  'vcenterManagedHostCount',
  'deploymentType',
  'services',
  'loggingAudit',
]);

const ALLOWED_ESXI_HOST_KEYS = new Set([
  'hostId',
  'hostname',
  'productName',
  'version',
  'build',
  'clusterName',
  'datacenterName',
  'managedByVcenter',
  'reportedVcenterHostname',
  'connectionState',
  'powerState',
  'inMaintenanceMode',
]);

export type VmwareCoverageLevel =
  | 'single_esxi_host'
  | 'multi_esxi_hosts'
  | 'vcenter_inventory'
  | 'partial_vcenter_inventory';

export type VmwareLifecycleStatus = 'supported' | 'extended_or_eos' | 'eol' | 'unknown';

export interface VmwareLifecycleSpec {
  readonly majorMinor: string;
  readonly displayName: string;
  readonly lifecycle: VmwareLifecycleStatus;
  readonly endOfGeneralSupport: string;
  readonly note: string;
}

/**
 * Known Broadcom/VMware vSphere major.minor lifecycle baselines.
 * Strictly lifecycle metadata — NEVER claims specific CVE presence from version strings alone.
 */
export const KNOWN_VMWARE_VERSION_LIFECYCLE: ReadonlyMap<string, VmwareLifecycleSpec> = new Map([
  [
    '8.0',
    {
      majorMinor: '8.0',
      displayName: 'VMware vSphere 8.0',
      lifecycle: 'supported',
      endOfGeneralSupport: '2027-10-11',
      note: 'VMware vSphere 8.0 is within Broadcom General Support (through Oct 2027). Lifecycle status does not verify individual security patch/CVE status without an authoritative advisory mapping.',
    },
  ],
  [
    '7.0',
    {
      majorMinor: '7.0',
      displayName: 'VMware vSphere 7.0',
      lifecycle: 'eol',
      endOfGeneralSupport: '2025-10-02',
      note: 'VMware vSphere 7.0 reached End of General Support on October 2, 2025; upgrade to a supported vSphere release is recommended.',
    },
  ],
  [
    '6.7',
    {
      majorMinor: '6.7',
      displayName: 'VMware vSphere 6.7',
      lifecycle: 'eol',
      endOfGeneralSupport: '2022-10-15',
      note: 'VMware vSphere 6.7 reached End of General Support in October 2022 and End of Technical Guidance in November 2023.',
    },
  ],
  [
    '6.5',
    {
      majorMinor: '6.5',
      displayName: 'VMware vSphere 6.5',
      lifecycle: 'eol',
      endOfGeneralSupport: '2022-10-15',
      note: 'VMware vSphere 6.5 reached End of General Support in October 2022 and End of Technical Guidance in November 2023.',
    },
  ],
  [
    '6.0',
    {
      majorMinor: '6.0',
      displayName: 'VMware vSphere 6.0',
      lifecycle: 'eol',
      endOfGeneralSupport: '2020-03-12',
      note: 'VMware vSphere 6.0 reached End of General Support in March 2020.',
    },
  ],
  [
    '5.5',
    {
      majorMinor: '5.5',
      displayName: 'VMware vSphere 5.5',
      lifecycle: 'eol',
      endOfGeneralSupport: '2018-09-19',
      note: 'VMware vSphere 5.5 reached End of General Support in September 2018.',
    },
  ],
]);

export interface VmwareBundleCollectionErrorRecord {
  readonly section: string;
  readonly item: string;
  readonly code: string;
  readonly message: string;
}

export interface VmwareBundleScopeMetadata {
  readonly coverageLevel: VmwareCoverageLevel;
  readonly collectionMethod: string;
  readonly collectionSource: string;
  readonly includesVcenter: boolean;
  readonly singleHostSnapshot: boolean;
  readonly vcenterWideClaimSupported: boolean;
  readonly esxiHostCountCollected: number;
  readonly totalEsxiHostsInInventory: number | null;
  readonly unsupportedAreas: readonly string[];
  readonly limitsApplied: {
    readonly maxHosts: number;
    readonly maxRecordsPerCategory: number;
    readonly maxOutputBytes: number;
    readonly maxRuntimeSeconds: number;
  };
  readonly truncatedSections: readonly string[];
}

export interface VmwareVcenterServiceStatus {
  readonly name: string;
  readonly state: 'started' | 'stopped' | 'unknown';
  readonly startupType: 'automatic' | 'manual' | 'disabled' | 'unknown';
  readonly exposedExternally?: boolean | null;
}

export interface VmwareVcenterLoggingAuditSummary {
  readonly remoteSyslogConfigured: boolean | null;
  readonly syslogProtocol: string | null;
  readonly syslogTargetsCount: number | null;
  readonly auditLoggingEnabled: boolean | null;
  readonly logForwardingStatus: string | null;
}

export interface VmwareVcenterMetadata {
  readonly present: boolean;
  readonly instanceId: string | null;
  readonly hostname: string | null;
  readonly productName: string;
  readonly version: string | null;
  readonly build: string | null;
  readonly apiVersion: string | null;
  readonly applianceOsVersion: string | null;
  readonly ssoDomain: string | null;
  readonly vcenterManagedHostCount: number | null;
  readonly deploymentType: string | null;
  readonly services: readonly VmwareVcenterServiceStatus[];
  readonly loggingAudit: VmwareVcenterLoggingAuditSummary | null;
}

export interface VmwareEsxiHostMetadata {
  readonly hostId: string;
  readonly hostname: string;
  readonly productName: string;
  readonly version: string | null;
  readonly build: string | null;
  readonly clusterName: string | null;
  readonly datacenterName: string | null;
  readonly managedByVcenter: boolean | null;
  readonly reportedVcenterHostname: string | null;
  readonly connectionState: string | null;
  readonly powerState: string | null;
  readonly inMaintenanceMode: boolean | null;
}

export interface VmwareVersionSupportEvaluation {
  readonly majorMinor: string | null;
  readonly displayName: string;
  readonly lifecycle: VmwareLifecycleStatus;
  readonly supported: boolean;
  readonly note: string;
}

export interface VmwareEnvironmentSupportResult {
  readonly supported: boolean;
  readonly vcenterSupport: VmwareVersionSupportEvaluation | null;
  readonly hostSupports: readonly {
    readonly hostId: string;
    readonly hostname: string;
    readonly evaluation: VmwareVersionSupportEvaluation;
  }[];
  readonly hasEolComponent: boolean;
  readonly hasUnknownVersionComponent: boolean;
  readonly supportNote: string;
}

export interface VmwareEvidenceConflict {
  readonly code: string;
  readonly severity: 'High' | 'Medium';
  readonly subject: string;
  readonly detail: string;
}

export interface ValidatedVmwareBundleEnvelope {
  readonly parsedSnapshot: ParsedOfflineSnapshot;
  readonly schemaId: string;
  readonly schemaVersion: string;
  readonly collectorName: string;
  readonly collectorVersion: string;
  readonly collectedAt: string;
  readonly stale: boolean;
  readonly ageHours: number;
  readonly scope: VmwareBundleScopeMetadata;
  readonly vcenter: VmwareVcenterMetadata;
  readonly esxiHosts: readonly VmwareEsxiHostMetadata[];
  readonly environmentSupport: VmwareEnvironmentSupportResult;
  readonly platformMetadata: DetectedPlatformMetadata;
  readonly crossLayerConflicts: readonly VmwareEvidenceConflict[];
  readonly bundleCollectionErrors: readonly VmwareBundleCollectionErrorRecord[];
  readonly modules: Record<string, unknown>;
  readonly secretLeakDetected: boolean;
}

export interface VmwareBundleValidationSummary {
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
  readonly scope?: VmwareBundleScopeMetadata;
  readonly vcenter?: {
    readonly present: boolean;
    readonly hostname: string | null;
    readonly version: string | null;
    readonly build: string | null;
  };
  readonly esxiHostCount?: number;
  readonly conflictCount?: number;
  readonly availableSections?: readonly string[];
  readonly collectionErrorCount?: number;
  readonly secretLeakRedacted?: boolean;
}

// Patterns that must NEVER be retained from untrusted VMware bundles
const VMWARE_SECRET_LEAK_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b(?:https?|ssh|ftp|sftp|ldaps?):\/\/[^/\s:@]+:[^/\s@]+@/gi, // Inline URL credentials
  /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, // JWT / OAuth / SAML bearer token
  /\bBearer\s+[A-Za-z0-9\-._~+/=]{12,}/gi,
  /\bBasic\s+(?!(?:authentication|credentials?|settings?|configuration|hardening|posture|disabled|enabled|digest)\b)[A-Za-z0-9+/=]{12,}/gi,
  /\bvmware-api-session-id\s*[:=]\s*[^\s"',;]+/gi,
  /\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b/g, // NTLM hash pair
  /\$6\$[A-Za-z0-9./]{8,}\$[A-Za-z0-9./]{32,}/g, // Linux/ESXi SHA-512 shadow hash
];

const VMWARE_FORBIDDEN_SECRET_KEYS =
  /^(password|vcenterPassword|esxiPassword|rootPassword|ssoPassword|adminPassword|bindPassword|sessionToken|sessionId|vmwareApiSessionId|apiToken|accessToken|refreshToken|idToken|authToken|privateKey|privateKeyPem|certificatePrivateKey|sslKey|keyMaterial|pfxData|pfxPassword|clientSecret|client_secret|secretValue|cookie|shadowHash|ticket|cloneTicket|samHash|ntlmHash)$/i;

export function scrubVmwareSensitiveContent(text: string): { scrubbed: string; leaked: boolean } {
  let leaked = false;
  let result = text;
  for (const pattern of VMWARE_SECRET_LEAK_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(result)) {
      leaked = true;
      pattern.lastIndex = 0;
      result = result.replace(pattern, '[REDACTED_SENSITIVE_MATERIAL]');
    }
  }
  return { scrubbed: result, leaked };
}

export function scrubObjectForVmwareSecrets(
  value: unknown,
  depth = 0
): { value: unknown; leaked: boolean } {
  if (depth > 16 || value === null || value === undefined) {
    return { value, leaked: false };
  }
  if (typeof value === 'string') {
    const res = scrubVmwareSensitiveContent(value);
    return { value: res.scrubbed, leaked: res.leaked };
  }
  if (Array.isArray(value)) {
    let leaked = false;
    const out = value.map((item) => {
      const r = scrubObjectForVmwareSecrets(item, depth + 1);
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
      if (VMWARE_FORBIDDEN_SECRET_KEYS.test(k)) {
        leaked = true;
        out[k] = '[REDACTED_SENSITIVE_MATERIAL]';
        continue;
      }
      const r = scrubObjectForVmwareSecrets(v, depth + 1);
      if (r.leaked) leaked = true;
      out[k] = r.value;
    }
    return { value: out, leaked };
  }
  return { value, leaked: false };
}

export function extractVmwareMajorMinor(version: string | null | undefined): string | null {
  if (!version || typeof version !== 'string') return null;
  const match = version.trim().match(/^(\d+)\.(\d+)/);
  if (!match) return null;
  return `${match[1]}.${match[2]}`;
}

export function evaluateVmwareVersionSupport(
  productLabel: string,
  version: string | null,
  build: string | null
): VmwareVersionSupportEvaluation {
  if (!version || !version.trim()) {
    return {
      majorMinor: null,
      displayName: `${productLabel} (Unknown Version)`,
      lifecycle: 'unknown',
      supported: false,
      note: `${productLabel} version was not provided; lifecycle support cannot be verified.`,
    };
  }
  const majorMinor = extractVmwareMajorMinor(version);
  if (!majorMinor) {
    return {
      majorMinor: null,
      displayName: `${productLabel} ${version}`,
      lifecycle: 'unknown',
      supported: false,
      note: `${productLabel} version '${version}' could not be parsed into a recognized major.minor lifecycle branch.`,
    };
  }
  const spec = KNOWN_VMWARE_VERSION_LIFECYCLE.get(majorMinor);
  if (!spec) {
    return {
      majorMinor,
      displayName: `${productLabel} ${version}${build ? ` (build ${build})` : ''}`,
      lifecycle: 'unknown',
      supported: false,
      note: `${productLabel} version '${version}' (branch ${majorMinor}) is outside the verified vSphere lifecycle table; verify support status manually. No vulnerabilities are inferred from version strings alone.`,
    };
  }
  return {
    majorMinor,
    displayName: `${productLabel} ${version}${build ? ` (build ${build})` : ''}`,
    lifecycle: spec.lifecycle,
    supported: spec.lifecycle === 'supported',
    note: spec.note,
  };
}

export function evaluateVmwareEnvironmentSupport(
  vcenter: VmwareVcenterMetadata,
  esxiHosts: readonly VmwareEsxiHostMetadata[]
): VmwareEnvironmentSupportResult {
  const vcenterSupport = vcenter.present
    ? evaluateVmwareVersionSupport(vcenter.productName || 'VMware vCenter Server', vcenter.version, vcenter.build)
    : null;

  const hostSupports = esxiHosts.map((h) => ({
    hostId: h.hostId,
    hostname: h.hostname,
    evaluation: evaluateVmwareVersionSupport(h.productName || 'VMware ESXi', h.version, h.build),
  }));

  const allEvals: VmwareVersionSupportEvaluation[] = [
    ...(vcenterSupport ? [vcenterSupport] : []),
    ...hostSupports.map((h) => h.evaluation),
  ];

  const hasEolComponent = allEvals.some((e) => e.lifecycle === 'eol');
  const hasUnknownVersionComponent =
    allEvals.length === 0 || allEvals.some((e) => e.lifecycle === 'unknown');
  const supported = !hasEolComponent && !hasUnknownVersionComponent;

  const notes: string[] = [];
  if (vcenterSupport) {
    notes.push(`vCenter: ${vcenterSupport.displayName} (${vcenterSupport.lifecycle}).`);
  }
  if (hostSupports.length > 0) {
    const supportedCount = hostSupports.filter((h) => h.evaluation.supported).length;
    const eolCount = hostSupports.filter((h) => h.evaluation.lifecycle === 'eol').length;
    const unknownCount = hostSupports.filter((h) => h.evaluation.lifecycle === 'unknown').length;
    notes.push(
      `ESXi hosts (${hostSupports.length}): ${supportedCount} supported, ${eolCount} EOL, ${unknownCount} unknown/unverified.`
    );
  }
  if (notes.length === 0) {
    notes.push('No vCenter or ESXi version metadata was available in the bundle.');
  }
  notes.push('Lifecycle evaluation does not claim CVE/vulnerability detection from version strings alone.');

  return {
    supported,
    vcenterSupport,
    hostSupports,
    hasEolComponent,
    hasUnknownVersionComponent,
    supportNote: notes.join(' '),
  };
}

export function detectVmwareCrossLayerConflicts(params: {
  readonly scope: VmwareBundleScopeMetadata;
  readonly vcenter: VmwareVcenterMetadata;
  readonly esxiHosts: readonly VmwareEsxiHostMetadata[];
}): VmwareEvidenceConflict[] {
  const conflicts: VmwareEvidenceConflict[] = [];
  const { scope, vcenter, esxiHosts } = params;

  const normalizedVcHost = vcenter.hostname?.trim().toLowerCase() || null;

  if (scope.includesVcenter && !vcenter.present) {
    conflicts.push({
      code: 'VCENTER_PRESENCE_CONFLICT',
      severity: 'Medium',
      subject: 'scope.includesVcenter vs vcenter.present',
      detail:
        'Bundle scope declares includesVcenter=true, but vcenter.present is false or vCenter metadata is missing.',
    });
  }

  if (
    vcenter.present &&
    vcenter.vcenterManagedHostCount !== null &&
    scope.totalEsxiHostsInInventory !== null &&
    vcenter.vcenterManagedHostCount !== scope.totalEsxiHostsInInventory
  ) {
    conflicts.push({
      code: 'INVENTORY_HOST_COUNT_CONFLICT',
      severity: 'Medium',
      subject: 'vcenter.vcenterManagedHostCount vs scope.totalEsxiHostsInInventory',
      detail: `vCenter metadata reports ${vcenter.vcenterManagedHostCount} managed host(s), whereas scope.totalEsxiHostsInInventory reports ${scope.totalEsxiHostsInInventory}.`,
    });
  }

  if (
    scope.vcenterWideClaimSupported &&
    scope.totalEsxiHostsInInventory !== null &&
    esxiHosts.length < scope.totalEsxiHostsInInventory
  ) {
    conflicts.push({
      code: 'PARTIAL_INVENTORY_OVERCLAIM_CONFLICT',
      severity: 'Medium',
      subject: 'scope.vcenterWideClaimSupported',
      detail: `Bundle claims vcenterWideClaimSupported=true, yet only ${esxiHosts.length} of ${scope.totalEsxiHostsInInventory} inventory ESXi host(s) are included.`,
    });
  }

  for (const host of esxiHosts) {
    const reportedVc = host.reportedVcenterHostname?.trim().toLowerCase() || null;
    if (vcenter.present && normalizedVcHost && reportedVc && reportedVc !== normalizedVcHost) {
      conflicts.push({
        code: 'HOST_VCENTER_IDENTITY_MISMATCH',
        severity: 'High',
        subject: host.hostname,
        detail: `ESXi host '${host.hostname}' reports management by vCenter '${host.reportedVcenterHostname}', which conflicts with bundle vCenter hostname '${vcenter.hostname}'.`,
      });
    }
    if (
      vcenter.present &&
      scope.coverageLevel === 'vcenter_inventory' &&
      host.managedByVcenter === false
    ) {
      conflicts.push({
        code: 'HOST_MANAGEMENT_STATE_CONFLICT',
        severity: 'Medium',
        subject: host.hostname,
        detail: `ESXi host '${host.hostname}' is included in a vcenter_inventory bundle while declaring managedByVcenter=false.`,
      });
    }
    if (host.managedByVcenter === false && reportedVc) {
      conflicts.push({
        code: 'HOST_SELF_CONFLICT_VCENTER_REF',
        severity: 'Medium',
        subject: host.hostname,
        detail: `ESXi host '${host.hostname}' declares managedByVcenter=false yet specifies reportedVcenterHostname='${host.reportedVcenterHostname}'.`,
      });
    }
  }

  return conflicts;
}

export type VmwareBundleParseResult =
  | { readonly ok: true; readonly bundle: ValidatedVmwareBundleEnvelope }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
      readonly errors: readonly string[];
    };

function asNullableString(v: unknown, maxLen = 160): string | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function asNullableNonNegInt(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return null;
  return Math.floor(v);
}

function asNullableBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

const VALID_COVERAGE_LEVELS = new Set<VmwareCoverageLevel>([
  'single_esxi_host',
  'multi_esxi_hosts',
  'vcenter_inventory',
  'partial_vcenter_inventory',
]);

export function parseAndValidateVmwareOfflineBundle(
  snapshot: OfflineSnapshotInput | undefined,
  options: { readonly now?: Date; readonly maxBundleAgeHours?: number } = {}
): VmwareBundleParseResult {
  if (!snapshot || typeof snapshot.rawContent !== 'string' || !snapshot.rawContent.trim()) {
    return {
      ok: false,
      code: 'MISSING_OFFLINE_BUNDLE',
      message: 'A VMware & Virtualization offline evidence bundle JSON payload is required.',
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
      message: 'Failed to validate VMware offline snapshot payload.',
      errors: ['Malformed or unreadable offline snapshot payload.'],
    };
  }

  if (parsedSnapshot.format !== 'json') {
    return {
      ok: false,
      code: 'UNSUPPORTED_VMWARE_BUNDLE_FORMAT',
      message: `VMware offline assessment requires JSON format (received '${parsedSnapshot.format}').`,
      errors: ['Provide the JSON file produced by collectors/vmware/sovaeye-vmware-collector.ps1 or an equivalent read-only export.'],
    };
  }

  const rawData = parsedSnapshot.structuredData;
  if (!rawData || typeof rawData !== 'object' || Array.isArray(rawData)) {
    return {
      ok: false,
      code: 'INVALID_VMWARE_BUNDLE_STRUCTURE',
      message: 'VMware offline bundle root must be a JSON object.',
      errors: ['Bundle root is not a JSON object.'],
    };
  }

  const scrubbed = scrubObjectForVmwareSecrets(rawData);
  const data = scrubbed.value as Record<string, unknown>;
  const errors: string[] = [];

  // Cross-platform rejection check before generic errors
  const schemaId = typeof data.schemaId === 'string' ? data.schemaId.trim() : '';
  if (schemaId && schemaId !== VMWARE_BUNDLE_SCHEMA_ID) {
    return {
      ok: false,
      code: 'CROSS_PLATFORM_BUNDLE_REJECTED',
      message: `Bundle schemaId '${schemaId}' is not a VMware & Virtualization bundle. Expected '${VMWARE_BUNDLE_SCHEMA_ID}'.`,
      errors: [
        `Unsupported bundle schemaId '${schemaId}'. Expected '${VMWARE_BUNDLE_SCHEMA_ID}'.`,
      ],
    };
  }

  const unknownTopKeys = Object.keys(data).filter((k) => !ALLOWED_TOP_LEVEL_KEYS.has(k));
  if (unknownTopKeys.length > 0) {
    errors.push(`Unexpected top-level property(ies) in VMware bundle: ${unknownTopKeys.join(', ')}.`);
  }

  if (schemaId !== VMWARE_BUNDLE_SCHEMA_ID) {
    errors.push(
      `Unsupported bundle schemaId '${schemaId || '(missing)'}'. Expected '${VMWARE_BUNDLE_SCHEMA_ID}'.`
    );
  }

  const schemaVersion = typeof data.schemaVersion === 'string' ? data.schemaVersion.trim() : '';
  if (!SUPPORTED_VMWARE_BUNDLE_SCHEMA_VERSIONS.has(schemaVersion)) {
    errors.push(
      `Unsupported VMware bundle schemaVersion '${schemaVersion || '(missing)'}'. Supported version(s): ${Array.from(SUPPORTED_VMWARE_BUNDLE_SCHEMA_VERSIONS).join(', ')}.`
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
    errors.push('scope metadata object is required to declare single-host, multi-host, or vCenter coverage boundaries.');
  } else {
    const badScopeKeys = Object.keys(rawScope).filter((k) => !ALLOWED_SCOPE_KEYS.has(k));
    if (badScopeKeys.length > 0) {
      errors.push(`Unexpected scope property(ies): ${badScopeKeys.join(', ')}.`);
    }
    const cov = typeof rawScope.coverageLevel === 'string' ? rawScope.coverageLevel.trim() : '';
    if (!VALID_COVERAGE_LEVELS.has(cov as VmwareCoverageLevel)) {
      errors.push(
        `scope.coverageLevel must be one of: ${Array.from(VALID_COVERAGE_LEVELS).join(', ')}.`
      );
    }
    if (
      (cov === 'single_esxi_host' || rawScope.singleHostSnapshot === true) &&
      rawScope.vcenterWideClaimSupported === true
    ) {
      errors.push(
        'A single ESXi host snapshot cannot claim vcenterWideClaimSupported=true.'
      );
    }
  }

  const rawVcenter = data.vcenter as Record<string, unknown> | undefined;
  if (rawVcenter !== undefined && rawVcenter !== null) {
    if (typeof rawVcenter !== 'object' || Array.isArray(rawVcenter)) {
      errors.push('vcenter metadata must be an object or null.');
    } else {
      const badVcKeys = Object.keys(rawVcenter).filter((k) => !ALLOWED_VCENTER_KEYS.has(k));
      if (badVcKeys.length > 0) {
        errors.push(`Unexpected vcenter property(ies): ${badVcKeys.join(', ')}.`);
      }
    }
  }

  const rawHosts = data.esxiHosts;
  if (!Array.isArray(rawHosts)) {
    errors.push('esxiHosts must be an array (may be empty if vCenter-only snapshot).');
  } else {
    if (rawHosts.length > MAX_VMWARE_HOSTS_IN_BUNDLE) {
      errors.push(
        `esxiHosts exceeds maximum bounded host count (${MAX_VMWARE_HOSTS_IN_BUNDLE}).`
      );
    }
    for (let i = 0; i < Math.min(rawHosts.length, MAX_VMWARE_HOSTS_IN_BUNDLE); i++) {
      const h = rawHosts[i];
      if (!h || typeof h !== 'object' || Array.isArray(h)) {
        errors.push(`esxiHosts[${i}] must be an object.`);
        continue;
      }
      const hr = h as Record<string, unknown>;
      const badHostKeys = Object.keys(hr).filter((k) => !ALLOWED_ESXI_HOST_KEYS.has(k));
      if (badHostKeys.length > 0) {
        errors.push(`Unexpected esxiHosts[${i}] property(ies): ${badHostKeys.join(', ')}.`);
      }
      if (typeof hr.hostname !== 'string' || !hr.hostname.trim()) {
        errors.push(`esxiHosts[${i}].hostname must be a non-empty string.`);
      }
    }
  }

  const rawModules = data.modules as Record<string, unknown> | undefined;
  if (!rawModules || typeof rawModules !== 'object' || Array.isArray(rawModules)) {
    errors.push('modules object containing VMware assessment evidence sections is required.');
  } else {
    const unknownSections = Object.keys(rawModules).filter(
      (k) => !ALLOWED_MODULE_SECTION_KEYS.has(k)
    );
    if (unknownSections.length > 0) {
      errors.push(`Unexpected VMware module section(s): ${unknownSections.join(', ')}.`);
    }
  }

  if (errors.length > 0) {
    return {
      ok: false,
      code: 'INVALID_VMWARE_BUNDLE_SCHEMA',
      message: `VMware offline evidence bundle failed schema validation (${errors.length} issue(s)).`,
      errors,
    };
  }

  const scopeRec = rawScope as Record<string, unknown>;
  const rawLimits =
    scopeRec.limitsApplied && typeof scopeRec.limitsApplied === 'object'
      ? (scopeRec.limitsApplied as Record<string, unknown>)
      : {};

  const esxiHosts: VmwareEsxiHostMetadata[] = (rawHosts as Record<string, unknown>[])
    .slice(0, MAX_VMWARE_HOSTS_IN_BUNDLE)
    .map((h, idx) => {
      const hostname = String(h.hostname).trim().slice(0, 128);
      return {
        hostId: asNullableString(h.hostId, 96) ?? `esxi-${idx + 1}-${hostname}`,
        hostname,
        productName: asNullableString(h.productName, 96) ?? 'VMware ESXi',
        version: asNullableString(h.version, 64),
        build: asNullableString(h.build, 64),
        clusterName: asNullableString(h.clusterName, 96),
        datacenterName: asNullableString(h.datacenterName, 96),
        managedByVcenter: asNullableBool(h.managedByVcenter),
        reportedVcenterHostname: asNullableString(h.reportedVcenterHostname, 128),
        connectionState: asNullableString(h.connectionState, 32),
        powerState: asNullableString(h.powerState, 32),
        inMaintenanceMode: asNullableBool(h.inMaintenanceMode),
      };
    });

  const vcRec = (rawVcenter && typeof rawVcenter === 'object'
    ? rawVcenter
    : {}) as Record<string, unknown>;
  const vcPresent = Boolean(vcRec.present);
  const rawVcServices = Array.isArray(vcRec.services) ? vcRec.services : [];
  const vcServices: VmwareVcenterServiceStatus[] = rawVcServices
    .filter((s): s is Record<string, unknown> => Boolean(s && typeof s === 'object' && !Array.isArray(s)))
    .slice(0, 60)
    .map((s) => {
      const rawState = String(s.state ?? 'unknown').toLowerCase().trim();
      const state: VmwareVcenterServiceStatus['state'] =
        rawState === 'started' || rawState === 'running'
          ? 'started'
          : rawState === 'stopped'
            ? 'stopped'
            : 'unknown';
      const rawStartup = String(s.startupType ?? 'unknown').toLowerCase().trim();
      const startupType: VmwareVcenterServiceStatus['startupType'] =
        rawStartup === 'automatic'
          ? 'automatic'
          : rawStartup === 'manual'
            ? 'manual'
            : rawStartup === 'disabled'
              ? 'disabled'
              : 'unknown';
      return {
        name: asNullableString(s.name, 96) ?? 'unknown-service',
        state,
        startupType,
        exposedExternally: asNullableBool(s.exposedExternally),
      };
    });

  const rawLoggingAudit =
    vcRec.loggingAudit && typeof vcRec.loggingAudit === 'object' && !Array.isArray(vcRec.loggingAudit)
      ? (vcRec.loggingAudit as Record<string, unknown>)
      : null;

  const vcenter: VmwareVcenterMetadata = {
    present: vcPresent,
    instanceId: asNullableString(vcRec.instanceId, 96),
    hostname: asNullableString(vcRec.hostname, 128),
    productName: asNullableString(vcRec.productName, 96) ?? 'VMware vCenter Server',
    version: asNullableString(vcRec.version, 64),
    build: asNullableString(vcRec.build, 64),
    apiVersion: asNullableString(vcRec.apiVersion, 64),
    applianceOsVersion: asNullableString(vcRec.applianceOsVersion, 96),
    ssoDomain: asNullableString(vcRec.ssoDomain, 128),
    vcenterManagedHostCount: asNullableNonNegInt(vcRec.vcenterManagedHostCount),
    deploymentType: asNullableString(vcRec.deploymentType, 64),
    services: vcServices,
    loggingAudit: rawLoggingAudit
      ? {
          remoteSyslogConfigured: asNullableBool(rawLoggingAudit.remoteSyslogConfigured),
          syslogProtocol: asNullableString(rawLoggingAudit.syslogProtocol, 32),
          syslogTargetsCount: asNullableNonNegInt(rawLoggingAudit.syslogTargetsCount),
          auditLoggingEnabled: asNullableBool(rawLoggingAudit.auditLoggingEnabled),
          logForwardingStatus: asNullableString(rawLoggingAudit.logForwardingStatus, 64),
        }
      : null,
  };

  const coverageLevel = String(scopeRec.coverageLevel).trim() as VmwareCoverageLevel;
  const singleHostSnapshot =
    typeof scopeRec.singleHostSnapshot === 'boolean'
      ? scopeRec.singleHostSnapshot
      : coverageLevel === 'single_esxi_host';

  const scope: VmwareBundleScopeMetadata = {
    coverageLevel,
    collectionMethod: asNullableString(scopeRec.collectionMethod, 96) ?? 'offline_powercli_export',
    collectionSource: asNullableString(scopeRec.collectionSource, 128) ?? 'offline_bundle',
    includesVcenter:
      typeof scopeRec.includesVcenter === 'boolean' ? scopeRec.includesVcenter : vcenter.present,
    singleHostSnapshot,
    vcenterWideClaimSupported:
      singleHostSnapshot
        ? false
        : typeof scopeRec.vcenterWideClaimSupported === 'boolean'
          ? scopeRec.vcenterWideClaimSupported
          : false,
    esxiHostCountCollected:
      asNullableNonNegInt(scopeRec.esxiHostCountCollected) ?? esxiHosts.length,
    totalEsxiHostsInInventory: asNullableNonNegInt(scopeRec.totalEsxiHostsInInventory),
    unsupportedAreas: Array.isArray(scopeRec.unsupportedAreas)
      ? scopeRec.unsupportedAreas
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .slice(0, 40)
          .map((s) => s.trim().slice(0, 96))
      : [],
    limitsApplied: {
      maxHosts: asNullableNonNegInt(rawLimits.maxHosts) ?? 25,
      maxRecordsPerCategory: asNullableNonNegInt(rawLimits.maxRecordsPerCategory) ?? 200,
      maxOutputBytes: asNullableNonNegInt(rawLimits.maxOutputBytes) ?? 491520,
      maxRuntimeSeconds: asNullableNonNegInt(rawLimits.maxRuntimeSeconds) ?? 120,
    },
    truncatedSections: Array.isArray(scopeRec.truncatedSections)
      ? scopeRec.truncatedSections
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .slice(0, 30)
          .map((s) => s.trim().slice(0, 64))
      : [],
  };

  const environmentSupport = evaluateVmwareEnvironmentSupport(vcenter, esxiHosts);
  const crossLayerConflicts = detectVmwareCrossLayerConflicts({
    scope,
    vcenter,
    esxiHosts,
  });

  const ageHours = Math.max(0, (now.getTime() - collectedDate.getTime()) / (1000 * 60 * 60));
  const maxAge = options.maxBundleAgeHours ?? DEFAULT_MAX_VMWARE_BUNDLE_AGE_HOURS;
  const stale = ageHours > maxAge;

  const bundleCollectionErrors: VmwareBundleCollectionErrorRecord[] = Array.isArray(
    data.collectionErrors
  )
    ? data.collectionErrors
        .slice(0, 200)
        .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object'))
        .map((e) => ({
          section: String(e.section ?? 'general').trim().slice(0, 64),
          item: String(e.item ?? 'unknown').trim().slice(0, 128),
          code: String(e.code ?? 'COLLECTION_ERROR').trim().slice(0, 64),
          message: String(e.message ?? 'Collection error recorded by collector.')
            .trim()
            .slice(0, 300),
        }))
    : [];

  const primaryHostLabel = vcenter.present
    ? vcenter.hostname || vcenter.instanceId || 'vcenter-server'
    : esxiHosts[0]?.hostname || 'esxi-host';

  const primaryVersion = vcenter.present
    ? vcenter.version || 'Unknown'
    : esxiHosts[0]?.version || 'Unknown';
  const primaryBuild = vcenter.present
    ? vcenter.build || 'Unknown'
    : esxiHosts[0]?.build || 'Unknown';

  const platformMetadata: DetectedPlatformMetadata = {
    distribution: vcenter.present
      ? `${vcenter.productName} ${primaryVersion} (${esxiHosts.length} ESXi host${esxiHosts.length === 1 ? '' : 's'})`
      : `VMware ESXi ${primaryVersion} (${esxiHosts.length} host${esxiHosts.length === 1 ? '' : 's'}, standalone/host scope)`,
    distributionId: vcenter.present ? 'vmware_vsphere' : 'vmware_esxi',
    distributionVersion: primaryVersion,
    kernelVersion: primaryBuild !== 'Unknown' ? `Build ${primaryBuild}` : 'Build uncollected',
    architecture: 'x86_64',
    hostIdentifier: primaryHostLabel,
    supportedDistribution: environmentSupport.supported,
    supportNote: environmentSupport.supportNote,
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
      vcenter,
      esxiHosts,
      environmentSupport,
      platformMetadata,
      crossLayerConflicts,
      bundleCollectionErrors,
      modules: rawModules as Record<string, unknown>,
      secretLeakDetected: scrubbed.leaked,
    },
  };
}

export function summarizeVmwareOfflineBundleValidation(
  snapshot: OfflineSnapshotInput | undefined
): VmwareBundleValidationSummary {
  const res = parseAndValidateVmwareOfflineBundle(snapshot);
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
    code: 'VMWARE_BUNDLE_VALIDATED',
    message: `Validated ${b.schemaId}@${b.schemaVersion} (${b.scope.coverageLevel}; ${b.vcenter.present ? `vCenter ${b.vcenter.hostname ?? 'present'}` : 'no vCenter'}, ${b.esxiHosts.length} ESXi host(s)).`,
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
    vcenter: {
      present: b.vcenter.present,
      hostname: b.vcenter.hostname,
      version: b.vcenter.version,
      build: b.vcenter.build,
    },
    esxiHostCount: b.esxiHosts.length,
    conflictCount: b.crossLayerConflicts.length,
    availableSections,
    collectionErrorCount: b.bundleCollectionErrors.length,
    secretLeakRedacted: b.secretLeakDetected,
  };
}

export function buildVmwareSectionEvidence(params: {
  readonly context: AssessmentModuleExecutionContext;
  readonly bundle: ValidatedVmwareBundleEnvelope;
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
        e.section === 'vcenter' ||
        e.section === 'esxiHosts' ||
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
        'Potential secret or prohibited credential material (vCenter/ESXi password, session token, private key, JWT, or inline URL credential) was detected in the imported VMware bundle and automatically redacted before evaluation.',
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
      vcenter: params.bundle.vcenter,
      esxiHosts: params.bundle.esxiHosts,
      environmentSupport: params.bundle.environmentSupport,
      platformMetadata: params.bundle.platformMetadata,
      crossLayerConflicts: params.bundle.crossLayerConflicts,
      section: params.sectionData,
      bundleErrors: params.bundle.bundleCollectionErrors.filter(
        (e) =>
          e.section === params.sectionName ||
          e.section === 'vcenter' ||
          e.section === 'esxiHosts' ||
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
