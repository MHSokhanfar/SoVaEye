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

export const STORAGE_BACKUP_BUNDLE_SCHEMA_ID = 'sovaeye.storage_backup.offline_bundle';
export const STORAGE_BACKUP_BUNDLE_SCHEMA_VERSION = '1.0.0';
export const SUPPORTED_STORAGE_BACKUP_BUNDLE_SCHEMA_VERSIONS: ReadonlySet<string> = new Set([
  '1.0.0',
]);
export const LEGACY_STORAGE_CONTRACT_SCHEMA_IDS: ReadonlySet<string> = new Set([
  'sovaeye.storage.backup_immutability',
  'sovaeye.storage.admin_mfa_rbac',
  'sovaeye.storage.encryption',
  'sovaeye.storage.nas_exports',
]);

export const DEFAULT_MAX_STORAGE_BUNDLE_AGE_HOURS = 168; // 7 days
export const MAX_STORAGE_COLLECTION_ERRORS = 200;
export const MAX_STORAGE_REPOSITORIES = 150;
export const MAX_BACKUP_JOBS = 200;
export const MAX_STORAGE_ADMIN_ACCOUNTS = 200;
export const MAX_STORAGE_ADMIN_ROLES = 100;
export const MAX_STORAGE_SERVICE_ACCOUNTS = 150;
export const MAX_ENCRYPTION_VOLUMES = 250;
export const MAX_TLS_ENDPOINTS = 100;
export const MAX_NFS_EXPORTS = 200;
export const MAX_SMB_SHARES = 200;
export const MAX_STORAGE_INTERFACES = 100;

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'schemaId',
  'schemaVersion',
  'collector',
  'collectedAt',
  'scope',
  'storageTarget',
  'collectionErrors',
  'modules',
]);

const ALLOWED_MODULE_SECTION_KEYS = new Set([
  'backupImmutability',
  'adminPlane',
  'encryption',
  'nasExports',
]);

const ALLOWED_SCOPE_KEYS = new Set([
  'coverageLevel',
  'collectionMethod',
  'collectionSource',
  'includedScopes',
  'excludedScopes',
  'inventoryComplete',
  'runtimeEnforcementVerified',
  'unsupportedAreas',
  'limitsApplied',
  'truncatedSections',
]);

const ALLOWED_STORAGE_TARGET_KEYS = new Set([
  'platform',
  'applianceId',
  'clusterName',
  'hostIdentifier',
  'domainName',
  'displayName',
  'environment',
  'siteOrRegion',
  'vendorVersion',
]);

export type StorageCoverageLevel =
  | 'appliance_and_backup_metadata'
  | 'backup_server_metadata_only'
  | 'nas_array_metadata_only';

export type StoragePlatformVendorId =
  | 'veeam'
  | 'netapp_ontap'
  | 'pure_storage'
  | 'rubrik'
  | 'cohesity'
  | 'dell_powerscale'
  | 'truenas'
  | 'aws_backup'
  | 'azure_backup'
  | 'multi_storage'
  | 'unknown';

export interface StorageBundleCollectionErrorRecord {
  readonly section: string;
  readonly item: string;
  readonly code: string;
  readonly message: string;
}

export interface StorageBundleScopeMetadata {
  readonly coverageLevel: StorageCoverageLevel;
  readonly collectionMethod: string;
  readonly collectionSource: string;
  readonly includedScopes: readonly string[];
  readonly excludedScopes: readonly string[];
  readonly inventoryComplete: boolean | null;
  readonly runtimeEnforcementVerified: boolean;
  readonly unsupportedAreas: readonly string[];
  readonly limitsApplied: {
    readonly maxRepositories: number;
    readonly maxExportsAndShares: number;
    readonly maxAccounts: number;
    readonly maxOutputBytes: number;
    readonly maxRuntimeSeconds: number;
  };
  readonly truncatedSections: readonly string[];
}

export interface StorageTargetMetadata {
  readonly platform: StoragePlatformVendorId;
  readonly platformDisplayName: string;
  readonly applianceId: string | null;
  readonly clusterName: string | null;
  readonly hostIdentifier: string | null;
  readonly domainName: string | null;
  readonly displayName: string;
  readonly environment: string | null;
  readonly siteOrRegion: string | null;
  readonly vendorVersion: string | null;
}

export interface StoragePlatformSupportEvaluation {
  readonly supported: boolean;
  readonly platformDisplayName: string;
  readonly note: string;
}

export interface ValidatedStorageBackupBundleEnvelope {
  readonly parsedSnapshot: ParsedOfflineSnapshot;
  readonly schemaId: string;
  readonly schemaVersion: string;
  readonly collectorName: string;
  readonly collectorVersion: string;
  readonly collectedAt: string;
  readonly stale: boolean;
  readonly ageHours: number;
  readonly scope: StorageBundleScopeMetadata;
  readonly storageTarget: StorageTargetMetadata;
  readonly platformSupport: StoragePlatformSupportEvaluation;
  readonly platformMetadata: DetectedPlatformMetadata;
  readonly bundleCollectionErrors: readonly StorageBundleCollectionErrorRecord[];
  readonly modules: Record<string, unknown>;
  readonly secretLeakDetected: boolean;
}

export interface StorageBackupBundleValidationSummary {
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
  readonly scope?: StorageBundleScopeMetadata;
  readonly storageTarget?: {
    readonly platform: StoragePlatformVendorId;
    readonly platformDisplayName: string;
    readonly displayName: string;
    readonly applianceId: string | null;
    readonly clusterName: string | null;
    readonly hostIdentifier: string | null;
    readonly domainName: string | null;
    readonly environment: string | null;
    readonly siteOrRegion: string | null;
    readonly vendorVersion: string | null;
  };
  readonly availableSections?: readonly string[];
  readonly collectionErrorCount?: number;
  readonly secretLeakRedacted?: boolean;
}

const KNOWN_STORAGE_VENDORS: ReadonlyMap<
  StoragePlatformVendorId,
  { name: string; supported: boolean }
> = new Map([
  ['veeam', { name: 'Veeam Backup & Replication', supported: true }],
  ['netapp_ontap', { name: 'NetApp ONTAP / SnapLock', supported: true }],
  ['pure_storage', { name: 'Pure Storage FlashArray / SafeMode', supported: true }],
  ['rubrik', { name: 'Rubrik Security Cloud / CDM', supported: true }],
  ['cohesity', { name: 'Cohesity DataProtect', supported: true }],
  ['dell_powerscale', { name: 'Dell PowerScale / Isilon', supported: true }],
  ['truenas', { name: 'TrueNAS SCALE / CORE', supported: true }],
  ['aws_backup', { name: 'AWS Backup / S3 Object Lock', supported: true }],
  ['azure_backup', { name: 'Azure Backup / Immutable Vault', supported: true }],
  ['multi_storage', { name: 'Multi-Vendor Storage & Backup Normalized Export', supported: true }],
  ['unknown', { name: 'Unrecognized Storage/Backup Platform', supported: false }],
]);

const VALID_COVERAGE_LEVELS = new Set<StorageCoverageLevel>([
  'appliance_and_backup_metadata',
  'backup_server_metadata_only',
  'nas_array_metadata_only',
]);

// Patterns that must NEVER be retained from untrusted Storage & Backup evidence bundles
const STORAGE_SECRET_LEAK_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
  /-----BEGIN (?:PKCS12|ENCRYPTED PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY)-----/g,
  /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, // JWTs
  /\bBearer\s+[A-Za-z0-9\-._~+/=]{12,}/gi,
  /\bBasic\s+(?!(?:authentication|auth|credentials?|settings?|configuration|hardening|posture|disabled|enabled|tier|sku)\b)[A-Za-z0-9+/=]{12,}/gi,
  /\b(?:https?|ssh|ftp|sftp|ldaps?|smb|nfs):\/\/[^/\s:@]+:[^/\s@]+@/gi,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bAccountKey=[A-Za-z0-9+/=]{20,}/gi,
  /\bSharedAccessSignature=[^\s"';]{12,}/gi,
  /[?&]sig=[A-Za-z0-9%+/=_-]{16,}/gi,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\b[A-Za-z0-9~._-]{3,5}8Q~[A-Za-z0-9~._-]{24,}\b/g,
  /\b(?:encryption_key|master_key|kmip_key|luks_passphrase|volume_key|api_token|client_secret|refresh_token|access_token|mfa_secret|totp_secret|recovery_code|private_key|password|snmp_auth_passphrase|snmp_priv_passphrase)\s*[:=]\s*(?!\[REDACTED)[^\s"',;]{6,}/gi,
];

const SAFE_STORAGE_METADATA_KEYS = new Set([
  'keyRotationEnabled',
  'keyRotationPolicyDays',
  'lastKeyRotationAgeDays',
  'keyAccessSeparatedFromVolumeAdmins',
  'keyMaterialExcluded',
  'customerManagedKeyRequired',
  'customerManagedKeyEnabled',
  'externalKmsConfigured',
  'keyVaultOrKmipHaEnabled',
  'passwordAuthDisabled',
  'mfaRequiredForAdmins',
  'breakGlassMfaExemptCount',
  'dedicatedBackupCredentialsIsolatedFromProdAd',
  'smbEncryptionEnabled',
  'smbSigningRequired',
  'anonymousAccessAllowed',
  'guestAccessEnabled',
  'publicManagementInterfaceExposed',
  'encryptionAtRestEnabled',
  'kmsProviderType',
  'keyManagementType',
  'encryptionAlgorithm',
  'minimumTlsVersion',
  'sharedAdminAccountsCount',
  'dormantAdminAccountsCount',
  'overPrivilegedServiceAccountCount',
  'lastAccessReviewAgeDays',
  'accessReviewAgeDays',
]);

const SENSITIVE_FIELD_NAME_PATTERN =
  /^(?:.*(?:password|passwd|pwd|secret|token|private[_-]?key|encryption[_-]?key|master[_-]?key|kmip[_-]?key|volume[_-]?key|luks[_-]?key|passphrase|credential|recovery[_-]?code|totp[_-]?secret|mfa[_-]?secret|sas[_-]?url|connection[_-]?string|client[_-]?secret|api[_-]?key).*)$/i;

function normalizeStoragePlatformVendor(raw: unknown): StoragePlatformVendorId {
  const val = typeof raw === 'string' ? raw.trim().toLowerCase().replace(/[\s-]+/g, '_') : '';
  if (val === 'veeam' || val === 'veeam_vbr') return 'veeam';
  if (val === 'netapp' || val === 'netapp_ontap' || val === 'ontap' || val === 'snaplock') {
    return 'netapp_ontap';
  }
  if (val === 'pure' || val === 'pure_storage' || val === 'safemode') return 'pure_storage';
  if (val === 'rubrik') return 'rubrik';
  if (val === 'cohesity') return 'cohesity';
  if (val === 'dell_powerscale' || val === 'powerscale' || val === 'isilon') {
    return 'dell_powerscale';
  }
  if (val === 'truenas' || val === 'freenas') return 'truenas';
  if (val === 'aws_backup' || val === 'aws') return 'aws_backup';
  if (val === 'azure_backup' || val === 'azure') return 'azure_backup';
  if (val === 'multi_storage' || val === 'mixed' || val === 'multi') return 'multi_storage';
  return 'unknown';
}

function scrubStorageSecretsRecursive(
  value: unknown,
  state: { leakDetected: boolean },
  depth = 0
): unknown {
  if (depth > 16 || value === null || value === undefined) return value;

  if (typeof value === 'string') {
    let out = value;
    for (const pattern of STORAGE_SECRET_LEAK_PATTERNS) {
      pattern.lastIndex = 0;
      if (pattern.test(out)) {
        state.leakDetected = true;
        pattern.lastIndex = 0;
        out = out.replace(pattern, '[REDACTED_SENSITIVE_MATERIAL]');
      }
    }
    return out;
  }

  if (Array.isArray(value)) {
    return value.map((item) => scrubStorageSecretsRecursive(item, state, depth + 1));
  }

  if (typeof value === 'object') {
    const out: Record<string, unknown> = Object.create(null);
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
        state.leakDetected = true;
        continue;
      }
      if (SENSITIVE_FIELD_NAME_PATTERN.test(k) && !SAFE_STORAGE_METADATA_KEYS.has(k)) {
        if (v !== null && v !== undefined && v !== '[REDACTED]') {
          state.leakDetected = true;
          out[k] = '[REDACTED]';
          continue;
        }
      }
      out[k] = scrubStorageSecretsRecursive(v, state, depth + 1);
    }
    return out;
  }

  return value;
}

function asNullableString(val: unknown, maxLen = 160): string | null {
  if (typeof val !== 'string') return null;
  const trimmed = val.trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

function sanitizeStringArray(val: unknown, maxItems = 100, maxLen = 128): string[] {
  if (!Array.isArray(val)) return [];
  const out: string[] = [];
  for (const item of val) {
    if (out.length >= maxItems) break;
    if (typeof item === 'string' && item.trim()) {
      out.push(item.trim().slice(0, maxLen));
    }
  }
  return out;
}

function parsePositiveInt(val: unknown, fallback: number): number {
  if (typeof val === 'number' && Number.isFinite(val) && val > 0) {
    return Math.floor(val);
  }
  return fallback;
}

function detectCrossDomainBundle(data: Record<string, unknown>): string | null {
  const schemaId = typeof data.schemaId === 'string' ? data.schemaId : '';
  if (
    schemaId &&
    schemaId !== STORAGE_BACKUP_BUNDLE_SCHEMA_ID &&
    !LEGACY_STORAGE_CONTRACT_SCHEMA_IDS.has(schemaId)
  ) {
    return `Offline bundle has schemaId '${schemaId}', which does not belong to Storage & Backup (expected '${STORAGE_BACKUP_BUNDLE_SCHEMA_ID}'). Cross-domain bundles are rejected.`;
  }
  if (data.host && typeof data.host === 'object') {
    return 'Offline bundle contains a Linux/Windows host block instead of a Storage & Backup storageTarget block.';
  }
  if (data.domainController && typeof data.domainController === 'object') {
    return 'Offline bundle contains an Active Directory domainController block instead of a Storage & Backup bundle.';
  }
  if (data.vcenter || data.esxiHosts) {
    return 'Offline bundle contains a VMware vCenter/ESXi block instead of a Storage & Backup bundle.';
  }
  if (data.device && typeof data.device === 'object') {
    return 'Offline bundle contains a Network & Firewall device block instead of a Storage & Backup bundle.';
  }
  if (data.cluster && typeof data.cluster === 'object') {
    return 'Offline bundle contains a Containers & Kubernetes cluster block instead of a Storage & Backup bundle.';
  }
  if (data.tenant && typeof data.tenant === 'object') {
    return 'Offline bundle contains a Cloud & Microsoft 365 tenant block instead of a Storage & Backup bundle.';
  }
  return null;
}

export type ParseStorageBackupBundleResult =
  | { readonly ok: true; readonly bundle: ValidatedStorageBackupBundleEnvelope }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
      readonly errors: readonly string[];
    };

export function parseAndValidateStorageBackupOfflineBundle(
  snapshot: OfflineSnapshotInput | undefined,
  options: { readonly now?: Date; readonly maxAgeHours?: number } = {}
): ParseStorageBackupBundleResult {
  if (!snapshot) {
    return {
      ok: false,
      code: 'MISSING_OFFLINE_BUNDLE',
      message: 'No offline Storage & Backup evidence bundle was provided.',
      errors: [
        'Upload or paste a JSON bundle generated by collectors/storage/sovaeye-storage-backup-collector.ps1 (sovaeye.storage_backup.offline_bundle).',
      ],
    };
  }

  let parsedSnapshot: ParsedOfflineSnapshot;
  try {
    parsedSnapshot = validateAndParseOfflineSnapshot(snapshot);
  } catch (err) {
    const code =
      err instanceof OfflineSnapshotValidationError ? err.code : 'INVALID_OFFLINE_SNAPSHOT';
    const message =
      err instanceof Error ? err.message : 'Invalid offline Storage & Backup evidence bundle.';
    return {
      ok: false,
      code,
      message,
      errors: [message],
    };
  }

  if (parsedSnapshot.format !== 'json') {
    return {
      ok: false,
      code: 'UNSUPPORTED_STORAGE_BUNDLE_FORMAT',
      message: `Storage & Backup offline assessment requires JSON format (received '${parsedSnapshot.format}').`,
      errors: [
        `Provide a sanitized JSON bundle conforming to ${STORAGE_BACKUP_BUNDLE_SCHEMA_ID} v${STORAGE_BACKUP_BUNDLE_SCHEMA_VERSION}. Never submit raw executable scripts or credential files.`,
      ],
    };
  }

  const rawData = parsedSnapshot.structuredData;
  if (!rawData || typeof rawData !== 'object' || Array.isArray(rawData)) {
    return {
      ok: false,
      code: 'INVALID_STORAGE_BUNDLE_STRUCTURE',
      message: 'Offline Storage & Backup evidence bundle root must be a JSON object.',
      errors: ['Bundle root JSON must be an object conforming to sovaeye.storage_backup.offline_bundle.'],
    };
  }

  const crossDomainError = detectCrossDomainBundle(rawData as Record<string, unknown>);
  if (crossDomainError) {
    return {
      ok: false,
      code: 'CROSS_PLATFORM_BUNDLE_REJECTED',
      message: crossDomainError,
      errors: [crossDomainError],
    };
  }

  const scrubState = { leakDetected: false };
  const data = scrubStorageSecretsRecursive(rawData, scrubState) as Record<string, unknown>;
  const errors: string[] = [];

  const unknownTop = Object.keys(data).filter((k) => !ALLOWED_TOP_LEVEL_KEYS.has(k));
  if (unknownTop.length > 0) {
    errors.push(`Unexpected top-level field(s): ${unknownTop.join(', ')}.`);
  }

  const schemaId = typeof data.schemaId === 'string' ? data.schemaId.trim() : '';
  if (
    schemaId !== STORAGE_BACKUP_BUNDLE_SCHEMA_ID &&
    !LEGACY_STORAGE_CONTRACT_SCHEMA_IDS.has(schemaId)
  ) {
    errors.push(
      `schemaId must be '${STORAGE_BACKUP_BUNDLE_SCHEMA_ID}' (got '${schemaId || 'missing'}').`
    );
  }

  const schemaVersion = typeof data.schemaVersion === 'string' ? data.schemaVersion.trim() : '';
  if (!SUPPORTED_STORAGE_BACKUP_BUNDLE_SCHEMA_VERSIONS.has(schemaVersion)) {
    errors.push(
      `Unsupported schemaVersion '${schemaVersion || 'missing'}'. Supported versions: ${[...SUPPORTED_STORAGE_BACKUP_BUNDLE_SCHEMA_VERSIONS].join(', ')}.`
    );
  }

  const collector = data.collector as Record<string, unknown> | undefined;
  if (!collector || typeof collector !== 'object' || Array.isArray(collector)) {
    errors.push('collector metadata object is required.');
  } else {
    if (typeof collector.name !== 'string' || !collector.name.trim()) {
      errors.push('collector.name must be a non-empty string.');
    }
    if (typeof collector.version !== 'string' || !collector.version.trim()) {
      errors.push('collector.version must be a non-empty string.');
    }
    if (collector.readOnly !== true) {
      errors.push('collector.readOnly must be boolean true for read-only storage & backup assessment.');
    }
  }

  const collectedAtRaw = typeof data.collectedAt === 'string' ? data.collectedAt.trim() : '';
  const collectedMs = Date.parse(collectedAtRaw);
  if (!collectedAtRaw || Number.isNaN(collectedMs)) {
    errors.push('collectedAt must be a valid ISO-8601 UTC timestamp.');
  }
  const nowMs = (options.now ?? new Date()).getTime();
  if (!Number.isNaN(collectedMs) && collectedMs - nowMs > 15 * 60 * 1000) {
    errors.push('collectedAt timestamp cannot be more than 15 minutes in the future.');
  }

  const rawScope = data.scope as Record<string, unknown> | undefined;
  if (!rawScope || typeof rawScope !== 'object' || Array.isArray(rawScope)) {
    errors.push('scope metadata object is required.');
  } else {
    const unknownScope = Object.keys(rawScope).filter((k) => !ALLOWED_SCOPE_KEYS.has(k));
    if (unknownScope.length > 0) {
      errors.push(`Unexpected scope field(s): ${unknownScope.join(', ')}.`);
    }
    if (!VALID_COVERAGE_LEVELS.has(rawScope.coverageLevel as StorageCoverageLevel)) {
      errors.push(
        `scope.coverageLevel must be one of: ${[...VALID_COVERAGE_LEVELS].join(', ')}.`
      );
    }
    if (typeof rawScope.collectionMethod !== 'string' || !rawScope.collectionMethod.trim()) {
      errors.push('scope.collectionMethod must be a non-empty string.');
    }
    if (typeof rawScope.collectionSource !== 'string' || !rawScope.collectionSource.trim()) {
      errors.push('scope.collectionSource must be a non-empty string.');
    }
    if (typeof rawScope.runtimeEnforcementVerified !== 'boolean') {
      errors.push('scope.runtimeEnforcementVerified must be an explicit boolean.');
    }
  }

  const rawTarget = data.storageTarget as Record<string, unknown> | undefined;
  if (!rawTarget || typeof rawTarget !== 'object' || Array.isArray(rawTarget)) {
    errors.push('storageTarget identity object is required.');
  } else {
    const unknownTarget = Object.keys(rawTarget).filter((k) => !ALLOWED_STORAGE_TARGET_KEYS.has(k));
    if (unknownTarget.length > 0) {
      errors.push(`Unexpected storageTarget field(s): ${unknownTarget.join(', ')}.`);
    }
    if (typeof rawTarget.platform !== 'string' || !rawTarget.platform.trim()) {
      errors.push('storageTarget.platform must be a non-empty string.');
    }
    if (typeof rawTarget.displayName !== 'string' || !rawTarget.displayName.trim()) {
      errors.push('storageTarget.displayName must be a non-empty string.');
    }
    const hasExplicitId = Boolean(
      asNullableString(rawTarget.applianceId) ||
        asNullableString(rawTarget.clusterName) ||
        asNullableString(rawTarget.hostIdentifier) ||
        asNullableString(rawTarget.domainName)
    );
    if (!hasExplicitId) {
      errors.push(
        'storageTarget must include at least one explicit identity field (applianceId, clusterName, hostIdentifier, or domainName).'
      );
    }
  }

  const rawModules = data.modules as Record<string, unknown> | undefined;
  if (!rawModules || typeof rawModules !== 'object' || Array.isArray(rawModules)) {
    errors.push('modules object containing Storage & Backup evidence sections is required.');
  } else {
    const unknownSections = Object.keys(rawModules).filter(
      (k) => !ALLOWED_MODULE_SECTION_KEYS.has(k)
    );
    if (unknownSections.length > 0) {
      errors.push(
        `Unexpected Storage & Backup module section(s): ${unknownSections.join(', ')}.`
      );
    }
  }

  if (errors.length > 0) {
    return {
      ok: false,
      code: 'INVALID_STORAGE_BUNDLE_SCHEMA',
      message: `Storage & Backup offline evidence bundle failed schema validation (${errors.length} issue(s)).`,
      errors,
    };
  }

  const scopeRec = rawScope as Record<string, unknown>;
  const targetRec = rawTarget as Record<string, unknown>;
  const rawLimits =
    scopeRec.limitsApplied && typeof scopeRec.limitsApplied === 'object'
      ? (scopeRec.limitsApplied as Record<string, unknown>)
      : {};

  const platform = normalizeStoragePlatformVendor(targetRec.platform);
  const vendorEntry = KNOWN_STORAGE_VENDORS.get(platform);
  const displayName = String(targetRec.displayName).trim().slice(0, 128);

  const storageTarget: StorageTargetMetadata = {
    platform,
    platformDisplayName: vendorEntry?.name ?? 'Unrecognized Storage/Backup Platform',
    applianceId: asNullableString(targetRec.applianceId, 128),
    clusterName: asNullableString(targetRec.clusterName, 128),
    hostIdentifier: asNullableString(targetRec.hostIdentifier, 160),
    domainName: asNullableString(targetRec.domainName, 160),
    displayName,
    environment: asNullableString(targetRec.environment, 64),
    siteOrRegion: asNullableString(targetRec.siteOrRegion, 64),
    vendorVersion: asNullableString(targetRec.vendorVersion, 64),
  };

  const platformSupport: StoragePlatformSupportEvaluation = vendorEntry?.supported
    ? {
        supported: true,
        platformDisplayName: vendorEntry.name,
        note: `Offline sanitized Storage & Backup metadata validated for ${vendorEntry.name}.`,
      }
    : {
        supported: false,
        platformDisplayName: 'Unrecognized Storage/Backup Platform',
        note: `Storage platform '${String(targetRec.platform)}' is not recognized by the deterministic Storage & Backup analyzer.`,
      };

  const scopeMeta: StorageBundleScopeMetadata = {
    coverageLevel: scopeRec.coverageLevel as StorageCoverageLevel,
    collectionMethod: String(scopeRec.collectionMethod).trim().slice(0, 128),
    collectionSource: String(scopeRec.collectionSource).trim().slice(0, 160),
    includedScopes: sanitizeStringArray(scopeRec.includedScopes, 100, 160),
    excludedScopes: sanitizeStringArray(scopeRec.excludedScopes, 100, 160),
    inventoryComplete:
      typeof scopeRec.inventoryComplete === 'boolean' ? scopeRec.inventoryComplete : null,
    runtimeEnforcementVerified: Boolean(scopeRec.runtimeEnforcementVerified),
    unsupportedAreas: sanitizeStringArray(scopeRec.unsupportedAreas, 40, 128),
    limitsApplied: {
      maxRepositories: parsePositiveInt(rawLimits.maxRepositories, MAX_STORAGE_REPOSITORIES),
      maxExportsAndShares: parsePositiveInt(rawLimits.maxExportsAndShares, MAX_NFS_EXPORTS),
      maxAccounts: parsePositiveInt(rawLimits.maxAccounts, MAX_STORAGE_ADMIN_ACCOUNTS),
      maxOutputBytes: parsePositiveInt(rawLimits.maxOutputBytes, 524288),
      maxRuntimeSeconds: parsePositiveInt(rawLimits.maxRuntimeSeconds, 120),
    },
    truncatedSections: sanitizeStringArray(scopeRec.truncatedSections, 30, 80),
  };

  const bundleCollectionErrors: StorageBundleCollectionErrorRecord[] = [];
  if (Array.isArray(data.collectionErrors)) {
    for (const rawErr of data.collectionErrors) {
      if (bundleCollectionErrors.length >= MAX_STORAGE_COLLECTION_ERRORS) break;
      if (!rawErr || typeof rawErr !== 'object') continue;
      const e = rawErr as Record<string, unknown>;
      bundleCollectionErrors.push({
        section: typeof e.section === 'string' ? e.section.slice(0, 64) : 'general',
        item: typeof e.item === 'string' ? e.item.slice(0, 96) : 'unknown',
        code: typeof e.code === 'string' ? e.code.slice(0, 64) : 'COLLECTION_WARNING',
        message: typeof e.message === 'string' ? e.message.slice(0, 320) : 'Unspecified warning.',
      });
    }
  }
  if (scrubState.leakDetected) {
    bundleCollectionErrors.push({
      section: 'security_redaction',
      item: 'offline_bundle',
      code: 'SENSITIVE_MATERIAL_REDACTED',
      message:
        'Potential credential, private key, encryption key, MFA secret, or SAS/API token pattern was stripped prior to evaluation.',
    });
  }

  const maxAgeHours = options.maxAgeHours ?? DEFAULT_MAX_STORAGE_BUNDLE_AGE_HOURS;
  const ageHours = Math.max(0, Math.round(((nowMs - collectedMs) / (1000 * 60 * 60)) * 10) / 10);
  const stale = ageHours > maxAgeHours;

  const primaryIdentifier =
    storageTarget.applianceId ??
    storageTarget.clusterName ??
    storageTarget.hostIdentifier ??
    storageTarget.domainName ??
    storageTarget.displayName;

  const platformMetadata: DetectedPlatformMetadata = {
    distribution: storageTarget.platformDisplayName,
    distributionId: storageTarget.platform,
    distributionVersion: storageTarget.vendorVersion ?? schemaVersion,
    kernelVersion: scopeMeta.runtimeEnforcementVerified
      ? 'Runtime Telemetry Verified'
      : 'Offline Configuration Metadata',
    architecture: 'storage_appliance',
    hostIdentifier: primaryIdentifier,
    supportedDistribution: platformSupport.supported,
    supportNote: platformSupport.note,
  };

  return {
    ok: true,
    bundle: {
      parsedSnapshot,
      schemaId,
      schemaVersion,
      collectorName: String((collector as Record<string, unknown>).name).trim().slice(0, 128),
      collectorVersion: String((collector as Record<string, unknown>).version).trim().slice(0, 64),
      collectedAt: new Date(collectedMs).toISOString(),
      stale,
      ageHours,
      scope: scopeMeta,
      storageTarget,
      platformSupport,
      platformMetadata,
      bundleCollectionErrors,
      modules: rawModules as Record<string, unknown>,
      secretLeakDetected: scrubState.leakDetected,
    },
  };
}

export function summarizeStorageBackupOfflineBundleValidation(
  snapshot: OfflineSnapshotInput | undefined,
  options: { readonly now?: Date } = {}
): StorageBackupBundleValidationSummary {
  const res = parseAndValidateStorageBackupOfflineBundle(snapshot, options);
  if (res.ok === false) {
    return {
      valid: false,
      code: res.code,
      message: res.message,
      errors: res.errors,
    };
  }
  const b = res.bundle;
  const availableSections = Object.keys(b.modules).filter((k) => {
    const sec = b.modules[k];
    return sec !== null && typeof sec === 'object';
  });
  return {
    valid: true,
    code: 'VALID_STORAGE_BACKUP_OFFLINE_BUNDLE',
    message: `Validated ${b.schemaId}@${b.schemaVersion} (${b.storageTarget.platformDisplayName} - ${b.storageTarget.displayName}, ${availableSections.length} section(s)).`,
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
    storageTarget: {
      platform: b.storageTarget.platform,
      platformDisplayName: b.storageTarget.platformDisplayName,
      displayName: b.storageTarget.displayName,
      applianceId: b.storageTarget.applianceId,
      clusterName: b.storageTarget.clusterName,
      hostIdentifier: b.storageTarget.hostIdentifier,
      domainName: b.storageTarget.domainName,
      environment: b.storageTarget.environment,
      siteOrRegion: b.storageTarget.siteOrRegion,
      vendorVersion: b.storageTarget.vendorVersion,
    },
    availableSections,
    collectionErrorCount: b.bundleCollectionErrors.length,
    secretLeakRedacted: b.secretLeakDetected,
  };
}

function normalizeScopeToken(raw: string | null | undefined): string {
  return (raw ?? '').trim().toLowerCase();
}

export function checkStorageTargetScopeMatch(
  storageTarget: StorageTargetMetadata,
  scopeMeta: StorageBundleScopeMetadata,
  targetHost: string,
  authorizationScope: string
): { readonly matched: boolean; readonly reason: string } {
  const candidates = new Set<string>(
    [
      storageTarget.applianceId,
      storageTarget.clusterName,
      storageTarget.hostIdentifier,
      storageTarget.domainName,
      storageTarget.displayName,
      scopeMeta.collectionSource,
      ...scopeMeta.includedScopes,
    ]
      .map((s) => normalizeScopeToken(s))
      .filter(Boolean)
  );

  const authTargets = [targetHost, authorizationScope]
    .map((s) => normalizeScopeToken(s))
    .filter(Boolean);

  for (const target of authTargets) {
    if (candidates.has(target)) {
      return { matched: true, reason: `Authorized target '${target}' matches bundle scope.` };
    }
    const targetPrefix = target.split('.')[0];
    for (const c of candidates) {
      if (
        (targetPrefix && targetPrefix.length >= 3 && c === targetPrefix) ||
        c.split('.')[0] === target
      ) {
        return { matched: true, reason: `Authorized target '${target}' matches short scope '${c}'.` };
      }
    }
  }

  return {
    matched: false,
    reason: `Authorized scope ('${targetHost}' / '${authorizationScope}') does not match the storage bundle identity (${storageTarget.applianceId || storageTarget.clusterName || storageTarget.hostIdentifier || storageTarget.displayName}). Cross-target bundle reuse is blocked.`,
  };
}

export function buildStorageBackupSectionEvidence(params: {
  readonly context: AssessmentModuleExecutionContext;
  readonly bundle: ValidatedStorageBackupBundleEnvelope;
  readonly moduleId: string;
  readonly evidenceType: string;
  readonly evidenceSource: string;
  readonly sectionKey: string;
  readonly normalizedData: Record<string, unknown>;
  readonly scopeMismatch?: { readonly matched: boolean; readonly reason: string };
}): {
  readonly evidence: readonly InfrastructureEvidence[];
  readonly collectionErrors: readonly AssessmentCollectionError[];
  readonly missingRequiredEvidenceIds: readonly string[];
} {
  const {
    context,
    bundle,
    moduleId,
    evidenceType,
    evidenceSource,
    sectionKey,
    normalizedData,
    scopeMismatch,
  } = params;

  const sectionErrors: AssessmentCollectionError[] = bundle.bundleCollectionErrors
    .filter((e) => e.section === sectionKey || e.section === 'general' || e.section === 'security_redaction')
    .map((e) => ({
      code: e.code,
      stage: 'evidence_collection',
      message: `[${e.section}/${e.item}] ${e.message}`,
      recoverable: true,
      timestamp: bundle.collectedAt,
    }));

  if (scopeMismatch && !scopeMismatch.matched) {
    sectionErrors.push({
      code: 'STORAGE_SCOPE_MISMATCH',
      stage: 'asset_scope_validation',
      message: scopeMismatch.reason,
      recoverable: false,
      timestamp: bundle.collectedAt,
    });
    return {
      evidence: [],
      collectionErrors: sectionErrors,
      missingRequiredEvidenceIds: [evidenceType],
    };
  }

  if (!bundle.platformSupport.supported) {
    sectionErrors.push({
      code: 'UNSUPPORTED_STORAGE_PLATFORM',
      stage: 'evidence_validation',
      message: bundle.platformSupport.note,
      recoverable: false,
      timestamp: bundle.collectedAt,
    });
  }

  const knownSecrets = context.credentialSecret?.secretValue
    ? [context.credentialSecret.secretValue]
    : [];

  const ev = createInfrastructureEvidence({
    assetId: context.asset.id,
    adapterId: context.profile.adapterId || 'offline_evidence_bundle',
    collectionMethod: 'offline_snapshot',
    sourceType: 'offline_snapshot',
    evidenceType,
    collectedAt: bundle.collectedAt,
    content: {
      schemaId: bundle.schemaId,
      schemaVersion: bundle.schemaVersion,
      sha256: bundle.parsedSnapshot.sha256,
      stale: bundle.stale,
      ageHours: bundle.ageHours,
      collectorName: bundle.collectorName,
      collectorVersion: bundle.collectorVersion,
      scope: bundle.scope,
      storageTarget: bundle.storageTarget,
      platformSupport: bundle.platformSupport,
      platformMetadata: bundle.platformMetadata,
      ...normalizedData,
    },
    sourceMetadata: {
      filename: bundle.parsedSnapshot.sanitizedFilename,
      rawSha256: bundle.parsedSnapshot.sha256,
      rawByteLength: bundle.parsedSnapshot.byteLength,
      sourceLabel: `${evidenceSource}:${bundle.schemaId}@${bundle.schemaVersion}`,
    },
    knownSecretsToScrub: knownSecrets,
  });

  return {
    evidence: [ev],
    collectionErrors: sectionErrors,
    missingRequiredEvidenceIds: [],
  };
}
