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

export const CLOUD_M365_BUNDLE_SCHEMA_ID = 'sovaeye.cloud_m365.offline_bundle';
export const CLOUD_M365_BUNDLE_SCHEMA_VERSION = '1.1.0';
export const SUPPORTED_CLOUD_M365_BUNDLE_SCHEMA_VERSIONS: ReadonlySet<string> = new Set([
  '1.0.0',
  '1.1.0',
]);
export const DEFAULT_MAX_CLOUD_BUNDLE_AGE_HOURS = 168; // 7 days
export const MAX_CLOUD_COLLECTION_ERRORS = 200;
export const MAX_CLOUD_IAM_PRINCIPALS = 250;
export const MAX_CLOUD_ACCESS_KEYS = 250;
export const MAX_CLOUD_WILDCARD_POLICIES = 250;
export const MAX_CLOUD_STORAGE_BUCKETS = 200;
export const MAX_M365_CA_POLICIES = 150;
export const MAX_M365_APP_GRANTS = 150;
export const MAX_M365_DOMAINS = 64;
export const MAX_CLOUD_AUDIT_TRAILS = 100;
export const MAX_CLOUD_ALERT_RULES = 100;
export const MAX_CLOUD_AUDIT_SCOPES = 100;
export const MAX_CLOUD_SECURITY_GROUPS = 150;
export const MAX_CLOUD_SG_RULES_PER_GROUP = 200;
export const MAX_CLOUD_TOTAL_SG_RULES = 600;
export const MAX_CLOUD_NETWORK_SCOPES = 100;
export const MAX_CLOUD_PUBLIC_INTERFACES = 100;

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'schemaId',
  'schemaVersion',
  'collector',
  'collectedAt',
  'scope',
  'tenant',
  'collectionErrors',
  'modules',
]);

const ALLOWED_MODULE_SECTION_KEYS = new Set([
  // Stage 8I.1 implemented sections
  'iamPosture',
  'objectStorage',
  'm365Tenant',
  // Stage 8I.2 implemented sections (backward-compatible with v1.0.0 and v1.1.0)
  'auditTrails',
  'networkPerimeter',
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

const ALLOWED_TENANT_KEYS = new Set([
  'provider',
  'tenantId',
  'tenantDomain',
  'subscriptionId',
  'accountId',
  'projectId',
  'displayName',
  'environment',
  'region',
]);

export type CloudCoverageLevel =
  | 'tenant_and_subscription_metadata'
  | 'tenant_metadata_only'
  | 'cloud_account_metadata_only';

export type CloudProviderId =
  | 'azure_m365'
  | 'microsoft_365'
  | 'azure'
  | 'aws'
  | 'gcp'
  | 'multi_cloud'
  | 'unknown';

export interface CloudBundleCollectionErrorRecord {
  readonly section: string;
  readonly item: string;
  readonly code: string;
  readonly message: string;
}

export interface CloudBundleScopeMetadata {
  readonly coverageLevel: CloudCoverageLevel;
  readonly collectionMethod: string;
  readonly collectionSource: string;
  readonly includedScopes: readonly string[];
  readonly excludedScopes: readonly string[];
  readonly inventoryComplete: boolean | null;
  readonly runtimeEnforcementVerified: boolean;
  readonly unsupportedAreas: readonly string[];
  readonly limitsApplied: {
    readonly maxPrincipals: number;
    readonly maxStorageBuckets: number;
    readonly maxPolicies: number;
    readonly maxOutputBytes: number;
    readonly maxRuntimeSeconds: number;
  };
  readonly truncatedSections: readonly string[];
}

export interface CloudTenantMetadata {
  readonly provider: CloudProviderId;
  readonly providerDisplayName: string;
  readonly tenantId: string | null;
  readonly tenantDomain: string | null;
  readonly subscriptionId: string | null;
  readonly accountId: string | null;
  readonly projectId: string | null;
  readonly displayName: string;
  readonly environment: string | null;
  readonly region: string | null;
}

export interface CloudPlatformSupportEvaluation {
  readonly supported: boolean;
  readonly providerDisplayName: string;
  readonly note: string;
}

export interface ValidatedCloudM365BundleEnvelope {
  readonly parsedSnapshot: ParsedOfflineSnapshot;
  readonly schemaId: string;
  readonly schemaVersion: string;
  readonly collectorName: string;
  readonly collectorVersion: string;
  readonly collectedAt: string;
  readonly stale: boolean;
  readonly ageHours: number;
  readonly scope: CloudBundleScopeMetadata;
  readonly tenant: CloudTenantMetadata;
  readonly platformSupport: CloudPlatformSupportEvaluation;
  readonly platformMetadata: DetectedPlatformMetadata;
  readonly bundleCollectionErrors: readonly CloudBundleCollectionErrorRecord[];
  readonly modules: Record<string, unknown>;
  readonly secretLeakDetected: boolean;
}

export interface CloudM365BundleValidationSummary {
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
  readonly scope?: CloudBundleScopeMetadata;
  readonly tenant?: {
    readonly provider: CloudProviderId;
    readonly providerDisplayName: string;
    readonly displayName: string;
    readonly tenantId: string | null;
    readonly tenantDomain: string | null;
    readonly subscriptionId: string | null;
    readonly accountId: string | null;
    readonly projectId: string | null;
    readonly environment: string | null;
    readonly region: string | null;
  };
  readonly availableSections?: readonly string[];
  readonly collectionErrorCount?: number;
  readonly secretLeakRedacted?: boolean;
}

const KNOWN_PROVIDER_DISPLAY: ReadonlyMap<
  CloudProviderId,
  { name: string; supported: boolean }
> = new Map([
  ['azure_m365', { name: 'Microsoft Azure & Microsoft 365 / Entra ID', supported: true }],
  ['microsoft_365', { name: 'Microsoft 365 & Entra ID', supported: true }],
  ['azure', { name: 'Microsoft Azure', supported: true }],
  ['aws', { name: 'Amazon Web Services (AWS)', supported: true }],
  ['gcp', { name: 'Google Cloud Platform (GCP)', supported: true }],
  ['multi_cloud', { name: 'Multi-Cloud & Microsoft 365 Normalized Export', supported: true }],
  ['unknown', { name: 'Unrecognized Cloud Provider', supported: false }],
]);

const VALID_COVERAGE_LEVELS = new Set<CloudCoverageLevel>([
  'tenant_and_subscription_metadata',
  'tenant_metadata_only',
  'cloud_account_metadata_only',
]);

// Patterns that must NEVER be retained from untrusted Cloud / M365 evidence bundles
const CLOUD_M365_SECRET_LEAK_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
  /-----BEGIN (?:PKCS12|ENCRYPTED PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY)-----/g,
  /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, // OAuth2 / OIDC JWTs
  /\bBearer\s+[A-Za-z0-9\-._~+/=]{12,}/gi,
  /\bBasic\s+(?!(?:authentication|auth|credentials?|settings?|configuration|hardening|posture|disabled|enabled|tier|sku)\b)[A-Za-z0-9+/=]{12,}/gi,
  /\b(?:https?|ssh|ftp|sftp|ldaps?):\/\/[^/\s:@]+:[^/\s@]+@/gi,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, // AWS access/session key IDs
  /\bAccountKey=[A-Za-z0-9+/=]{20,}/gi, // Azure Storage connection string key
  /\bSharedAccessSignature=[^\s"';]{12,}/gi, // Azure SAS token
  /[?&]sig=[A-Za-z0-9%+/=_-]{16,}/gi, // Azure SAS URL signature
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/g,
  /\bAIza[0-9A-Za-z\-_]{35}\b/g,
  /\bya29\.[A-Za-z0-9\-_]{20,}\b/g, // Google OAuth access token
  /\b[A-Za-z0-9~._-]{3,5}8Q~[A-Za-z0-9~._-]{24,}\b/g, // Entra ID / Azure AD app client secret format
  /\b(?:client_secret|refresh_token|access_token|id_token|aws_secret_access_key|mfa_secret|totp_secret|recovery_code|private_key|password)\s*[:=]\s*(?!\[REDACTED)[^\s"',;]{6,}/gi,
];

// Legitimate non-secret boolean/numeric/label metadata keys that must NOT be falsely redacted
const SAFE_CLOUD_M365_METADATA_KEYS = new Set([
  'rootHardwareMfaEnabled',
  'rootMfaEnabled',
  'rootAccessKeysActiveCount',
  'activeStaticAccessKeysCount',
  'staleAccessKeysCount',
  'unusedAccessKeysCount',
  'maxObservedAccessKeyAgeDays',
  'accessKeyAgeDays',
  'accessKeyLastUsedDays',
  'accessKeyStatus',
  'accessKeyRotationPolicyDays',
  'staticKeysWithoutFederationCount',
  'workloadIdentityFederationEnabled',
  'longLivedServiceAccountKeyCount',
  'customerManagedKeyEnabled',
  'kmsKeyRotationEnabled',
  'keyManagementType',
  'keyVaultPurgeProtectionEnabled',
  'keyVaultSoftDeleteEnabled',
  'tokenProtectionPolicyConfigured',
  'legacyAuthBlocked',
  'legacyAuthConditionalAccessPolicyPresent',
  'securityDefaultsEnabled',
  'globalAdminMfaEnforced',
  'globalAdminPhishingResistantMfaEnforced',
  'allUsersMfaPolicyPresent',
  'externalForwardingBlocked',
  'blockPublicAccessEnabled',
  'publicAccessPreventionEnforced',
  'allowBlobPublicAccess',
  'httpsOnlyEnforced',
  'minTlsVersion',
  'encryptionAtRestEnabled',
  'encryptionType',
  'encryptionEffectivenessVerified',
  'versioningEnabled',
  'softDeleteEnabled',
  'immutabilityPolicyConfigured',
  'sharedKeyAccessDisabled',
  'allowSharedKeyAccess',
  'dkimEnabled',
  'spfConfigured',
  'dmarcPolicy',
  'unifiedAuditLogEnabled',
  'runtimeEnforcementVerified',
  'inventoryComplete',
  // Stage 8I.2 safe metadata keys (audit trails & network perimeter)
  'kmsKeyEncryptionEnabled',
  'logFileValidationEnabled',
  'retentionLockConfigured',
  'centralizedForwardingConfigured',
  'destinationPublicAccessBlocked',
  'destinationAccessRestricted',
  'runtimeIngestionVerified',
  'runtimeReachabilityVerified',
  'defaultDenyIngress',
  'defaultDenyEgress',
  'flowLogsEnabled',
  'capturesRejectedTraffic',
  'sourceIpRestricted',
]);

const CLOUD_M365_FORBIDDEN_SECRET_KEY_PATTERN =
  /(^secret$|^secrets$|secret[_-]?val|secret[_-]?key|client[_-]?secret|app[_-]?secret|access[_-]?token|refresh[_-]?token|id[_-]?token|bearer[_-]?token|oauth[_-]?token|sas[_-]?token|session[_-]?token|password|passwd|passphrase|pwd|private[_-]?key|pfx[_-]?data|cert[_-]?private|pkcs12|recovery[_-]?code|backup[_-]?code|mfa[_-]?secret|totp[_-]?secret|otp[_-]?seed|connection[_-]?string|account[_-]?key|aws[_-]?secret|gcp[_-]?private|service[_-]?account[_-]?json|api[_-]?key|cookie|credential)/i;

export function scrubCloudM365SensitiveContent(text: string): {
  scrubbed: string;
  leaked: boolean;
} {
  let leaked = false;
  let result = text;
  for (const pattern of CLOUD_M365_SECRET_LEAK_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(result)) {
      leaked = true;
      pattern.lastIndex = 0;
      result = result.replace(pattern, '[REDACTED_SENSITIVE_MATERIAL]');
    }
  }
  return { scrubbed: result, leaked };
}

export function scrubObjectForCloudM365Secrets(
  value: unknown,
  depth = 0
): { value: unknown; leaked: boolean } {
  if (depth > 16 || value === null || value === undefined) {
    return { value, leaked: false };
  }
  if (typeof value === 'string') {
    const res = scrubCloudM365SensitiveContent(value);
    return { value: res.scrubbed, leaked: res.leaked };
  }
  if (Array.isArray(value)) {
    let leaked = false;
    const out = value.map((item) => {
      const r = scrubObjectForCloudM365Secrets(item, depth + 1);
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
      if (
        !SAFE_CLOUD_M365_METADATA_KEYS.has(k) &&
        CLOUD_M365_FORBIDDEN_SECRET_KEY_PATTERN.test(k)
      ) {
        leaked = true;
        out[k] = '[REDACTED_SENSITIVE_MATERIAL]';
        continue;
      }
      const r = scrubObjectForCloudM365Secrets(v, depth + 1);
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

export function normalizeCloudProvider(raw: unknown): CloudProviderId {
  if (typeof raw !== 'string') return 'unknown';
  const v = raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (v === 'azure_m365' || v === 'azure_and_m365' || v === 'microsoft_cloud') return 'azure_m365';
  if (v === 'microsoft_365' || v === 'm365' || v === 'entra_id' || v === 'office365') {
    return 'microsoft_365';
  }
  if (v === 'azure' || v === 'microsoft_azure') return 'azure';
  if (v === 'aws' || v === 'amazon_web_services') return 'aws';
  if (v === 'gcp' || v === 'google_cloud' || v === 'google_cloud_platform') return 'gcp';
  if (v === 'multi_cloud' || v === 'multicloud' || v === 'hybrid_cloud') return 'multi_cloud';
  return 'unknown';
}

export function evaluateCloudPlatformSupport(
  tenant: CloudTenantMetadata
): CloudPlatformSupportEvaluation {
  const entry = KNOWN_PROVIDER_DISPLAY.get(tenant.provider);
  if (!entry || !entry.supported) {
    return {
      supported: false,
      providerDisplayName: tenant.providerDisplayName || 'Unrecognized Cloud Provider',
      note: `Cloud provider '${tenant.provider}' is not in the supported Cloud & Microsoft 365 provider catalog; checks evaluate only explicitly provided normalized metadata without fabricating compliance.`,
    };
  }
  return {
    supported: true,
    providerDisplayName: entry.name,
    note: `Normalized offline Cloud & Microsoft 365 configuration export for ${entry.name} (${tenant.displayName}). Offline exports evaluate policy and resource metadata only and never prove live runtime enforcement or inspect stored object/mailbox payloads.`,
  };
}

/**
 * Enforces explicit tenant / subscription / cloud account scope binding so an operator
 * cannot evaluate Tenant A's offline bundle under an authorization scoped to Tenant B.
 */
export function checkCloudTenantScopeMatch(
  bundle: ValidatedCloudM365BundleEnvelope,
  targetScope: string
): { readonly matches: boolean; readonly reason?: string } {
  const normalizedTarget = targetScope.trim().toLowerCase();
  if (!normalizedTarget) {
    return { matches: false, reason: 'Target Cloud / Microsoft 365 tenant or account scope is empty.' };
  }

  const candidates = new Set<string>();
  const addCandidate = (value: string | null | undefined) => {
    if (!value) return;
    const lower = value.trim().toLowerCase();
    if (!lower) return;
    candidates.add(lower);
    if (lower.includes('.')) {
      const firstLabel = lower.split('.')[0];
      if (firstLabel && firstLabel.length >= 3) {
        candidates.add(firstLabel);
      }
    }
  };

  addCandidate(bundle.tenant.displayName);
  addCandidate(bundle.tenant.tenantId);
  addCandidate(bundle.tenant.tenantDomain);
  addCandidate(bundle.tenant.subscriptionId);
  addCandidate(bundle.tenant.accountId);
  addCandidate(bundle.tenant.projectId);

  const cleanedTarget = normalizedTarget
    .replace(/^https?:\/\//i, '')
    .split(/[/:]/)[0]
    ?.trim();

  if (
    candidates.has(normalizedTarget) ||
    (cleanedTarget && candidates.has(cleanedTarget))
  ) {
    return { matches: true };
  }

  const ids = [
    bundle.tenant.tenantDomain ? `domain=${bundle.tenant.tenantDomain}` : null,
    bundle.tenant.tenantId ? `tenantId=${bundle.tenant.tenantId}` : null,
    bundle.tenant.subscriptionId ? `subscriptionId=${bundle.tenant.subscriptionId}` : null,
    bundle.tenant.accountId ? `accountId=${bundle.tenant.accountId}` : null,
    bundle.tenant.projectId ? `projectId=${bundle.tenant.projectId}` : null,
  ]
    .filter(Boolean)
    .join(', ');

  return {
    matches: false,
    reason: `Offline bundle tenant/account '${bundle.tenant.displayName}' (${ids || 'no explicit tenant/account IDs'}) does not match authorized target scope '${targetScope}'.`,
  };
}

export type CloudM365BundleParseResult =
  | { readonly ok: true; readonly bundle: ValidatedCloudM365BundleEnvelope }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
      readonly errors: readonly string[];
    };

export function parseAndValidateCloudM365OfflineBundle(
  snapshot: OfflineSnapshotInput | undefined,
  options: { readonly now?: Date; readonly maxBundleAgeHours?: number } = {}
): CloudM365BundleParseResult {
  if (!snapshot || typeof snapshot.rawContent !== 'string' || !snapshot.rawContent.trim()) {
    return {
      ok: false,
      code: 'MISSING_OFFLINE_BUNDLE',
      message: 'A Cloud & Microsoft 365 offline evidence bundle JSON payload is required.',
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
      message: 'Failed to validate Cloud & Microsoft 365 offline snapshot payload.',
      errors: ['Malformed or unreadable offline snapshot payload.'],
    };
  }

  if (parsedSnapshot.format !== 'json') {
    return {
      ok: false,
      code: 'UNSUPPORTED_CLOUD_BUNDLE_FORMAT',
      message: `Cloud & Microsoft 365 offline assessment requires JSON format (received '${parsedSnapshot.format}').`,
      errors: [
        `Provide a sanitized JSON bundle conforming to ${CLOUD_M365_BUNDLE_SCHEMA_ID} v${CLOUD_M365_BUNDLE_SCHEMA_VERSION}. Never submit raw executable scripts or credential files.`,
      ],
    };
  }

  const rawData = parsedSnapshot.structuredData;
  if (!rawData || typeof rawData !== 'object' || Array.isArray(rawData)) {
    return {
      ok: false,
      code: 'INVALID_CLOUD_BUNDLE_STRUCTURE',
      message: 'Cloud & Microsoft 365 offline bundle root must be a JSON object.',
      errors: ['Bundle root is not a JSON object.'],
    };
  }

  const scrubbed = scrubObjectForCloudM365Secrets(rawData);
  const data = scrubbed.value as Record<string, unknown>;
  const errors: string[] = [];

  // Cross-domain / cross-platform bundle rejection
  const schemaId = typeof data.schemaId === 'string' ? data.schemaId.trim() : '';
  if (schemaId && schemaId !== CLOUD_M365_BUNDLE_SCHEMA_ID) {
    return {
      ok: false,
      code: 'CROSS_PLATFORM_BUNDLE_REJECTED',
      message: `Bundle schemaId '${schemaId}' is not a Cloud & Microsoft 365 bundle. Expected '${CLOUD_M365_BUNDLE_SCHEMA_ID}'.`,
      errors: [
        `Unsupported bundle schemaId '${schemaId}'. Expected '${CLOUD_M365_BUNDLE_SCHEMA_ID}'.`,
      ],
    };
  }

  const unknownTopKeys = Object.keys(data).filter((k) => !ALLOWED_TOP_LEVEL_KEYS.has(k));
  if (unknownTopKeys.length > 0) {
    errors.push(
      `Unexpected top-level property(ies) in Cloud & Microsoft 365 bundle: ${unknownTopKeys.join(', ')}.`
    );
  }

  if (schemaId !== CLOUD_M365_BUNDLE_SCHEMA_ID) {
    errors.push(
      `Unsupported bundle schemaId '${schemaId || '(missing)'}'. Expected '${CLOUD_M365_BUNDLE_SCHEMA_ID}'.`
    );
  }

  const schemaVersion = typeof data.schemaVersion === 'string' ? data.schemaVersion.trim() : '';
  if (!SUPPORTED_CLOUD_M365_BUNDLE_SCHEMA_VERSIONS.has(schemaVersion)) {
    errors.push(
      `Unsupported Cloud & Microsoft 365 bundle schemaVersion '${schemaVersion || '(missing)'}'. Supported version(s): ${Array.from(SUPPORTED_CLOUD_M365_BUNDLE_SCHEMA_VERSIONS).join(', ')}.`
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
    errors.push('scope metadata object is required to declare tenant/account collection boundaries.');
  } else {
    const badScopeKeys = Object.keys(rawScope).filter((k) => !ALLOWED_SCOPE_KEYS.has(k));
    if (badScopeKeys.length > 0) {
      errors.push(`Unexpected scope property(ies): ${badScopeKeys.join(', ')}.`);
    }
    const cov = typeof rawScope.coverageLevel === 'string' ? rawScope.coverageLevel.trim() : '';
    if (!VALID_COVERAGE_LEVELS.has(cov as CloudCoverageLevel)) {
      errors.push(
        `scope.coverageLevel must be one of: ${Array.from(VALID_COVERAGE_LEVELS).join(', ')}.`
      );
    }
  }

  const rawTenant = data.tenant as Record<string, unknown> | undefined;
  if (!rawTenant || typeof rawTenant !== 'object' || Array.isArray(rawTenant)) {
    errors.push('tenant metadata object is required.');
  } else {
    const badTenantKeys = Object.keys(rawTenant).filter((k) => !ALLOWED_TENANT_KEYS.has(k));
    if (badTenantKeys.length > 0) {
      errors.push(`Unexpected tenant property(ies): ${badTenantKeys.join(', ')}.`);
    }
    if (typeof rawTenant.provider !== 'string' || !rawTenant.provider.trim()) {
      errors.push('tenant.provider must be a non-empty string.');
    }
    if (typeof rawTenant.displayName !== 'string' || !rawTenant.displayName.trim()) {
      errors.push('tenant.displayName must be a non-empty string.');
    }
    const hasExplicitId = Boolean(
      asNullableString(rawTenant.tenantId) ||
        asNullableString(rawTenant.tenantDomain) ||
        asNullableString(rawTenant.subscriptionId) ||
        asNullableString(rawTenant.accountId) ||
        asNullableString(rawTenant.projectId)
    );
    if (!hasExplicitId) {
      errors.push(
        'tenant must include at least one explicit identity field (tenantId, tenantDomain, subscriptionId, accountId, or projectId).'
      );
    }
  }

  const rawModules = data.modules as Record<string, unknown> | undefined;
  if (!rawModules || typeof rawModules !== 'object' || Array.isArray(rawModules)) {
    errors.push('modules object containing Cloud & Microsoft 365 evidence sections is required.');
  } else {
    const unknownSections = Object.keys(rawModules).filter(
      (k) => !ALLOWED_MODULE_SECTION_KEYS.has(k)
    );
    if (unknownSections.length > 0) {
      errors.push(
        `Unexpected Cloud & Microsoft 365 module section(s): ${unknownSections.join(', ')}.`
      );
    }
  }

  if (errors.length > 0) {
    return {
      ok: false,
      code: 'INVALID_CLOUD_BUNDLE_SCHEMA',
      message: `Cloud & Microsoft 365 offline evidence bundle failed schema validation (${errors.length} issue(s)).`,
      errors,
    };
  }

  const scopeRec = rawScope as Record<string, unknown>;
  const tenantRec = rawTenant as Record<string, unknown>;
  const rawLimits =
    scopeRec.limitsApplied && typeof scopeRec.limitsApplied === 'object'
      ? (scopeRec.limitsApplied as Record<string, unknown>)
      : {};

  const provider = normalizeCloudProvider(tenantRec.provider);
  const provEntry = KNOWN_PROVIDER_DISPLAY.get(provider);
  const displayName = String(tenantRec.displayName).trim().slice(0, 128);

  const tenant: CloudTenantMetadata = {
    provider,
    providerDisplayName: provEntry?.name ?? 'Unrecognized Cloud Provider',
    tenantId: asNullableString(tenantRec.tenantId, 128),
    tenantDomain: asNullableString(tenantRec.tenantDomain, 160),
    subscriptionId: asNullableString(tenantRec.subscriptionId, 128),
    accountId: asNullableString(tenantRec.accountId, 128),
    projectId: asNullableString(tenantRec.projectId, 128),
    displayName,
    environment: asNullableString(tenantRec.environment, 48),
    region: asNullableString(tenantRec.region, 64),
  };

  const coverageLevel = String(scopeRec.coverageLevel).trim() as CloudCoverageLevel;
  const scope: CloudBundleScopeMetadata = {
    coverageLevel,
    collectionMethod:
      asNullableString(scopeRec.collectionMethod, 96) ?? 'offline_readonly_cloud_export',
    collectionSource: asNullableString(scopeRec.collectionSource, 128) ?? 'offline_bundle',
    includedScopes: Array.isArray(scopeRec.includedScopes)
      ? scopeRec.includedScopes
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .slice(0, 64)
          .map((s) => s.trim().slice(0, 128))
      : [],
    excludedScopes: Array.isArray(scopeRec.excludedScopes)
      ? scopeRec.excludedScopes
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .slice(0, 64)
          .map((s) => s.trim().slice(0, 128))
      : [],
    inventoryComplete:
      typeof scopeRec.inventoryComplete === 'boolean' ? scopeRec.inventoryComplete : null,
    runtimeEnforcementVerified: scopeRec.runtimeEnforcementVerified === true,
    unsupportedAreas: Array.isArray(scopeRec.unsupportedAreas)
      ? scopeRec.unsupportedAreas
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .slice(0, 40)
          .map((s) => s.trim().slice(0, 96))
      : [],
    limitsApplied: {
      maxPrincipals: asNullableNonNegInt(rawLimits.maxPrincipals) ?? MAX_CLOUD_IAM_PRINCIPALS,
      maxStorageBuckets: asNullableNonNegInt(rawLimits.maxStorageBuckets) ?? MAX_CLOUD_STORAGE_BUCKETS,
      maxPolicies: asNullableNonNegInt(rawLimits.maxPolicies) ?? MAX_M365_CA_POLICIES,
      maxOutputBytes: asNullableNonNegInt(rawLimits.maxOutputBytes) ?? 491520,
      maxRuntimeSeconds: asNullableNonNegInt(rawLimits.maxRuntimeSeconds) ?? 90,
    },
    truncatedSections: Array.isArray(scopeRec.truncatedSections)
      ? scopeRec.truncatedSections
          .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
          .slice(0, 30)
          .map((s) => s.trim().slice(0, 64))
      : [],
  };

  const platformSupport = evaluateCloudPlatformSupport(tenant);
  const ageHours = Math.max(0, (now.getTime() - collectedDate.getTime()) / (1000 * 60 * 60));
  const maxAge = options.maxBundleAgeHours ?? DEFAULT_MAX_CLOUD_BUNDLE_AGE_HOURS;
  const stale = ageHours > maxAge;

  const bundleCollectionErrors: CloudBundleCollectionErrorRecord[] = Array.isArray(
    data.collectionErrors
  )
    ? data.collectionErrors
        .slice(0, MAX_CLOUD_COLLECTION_ERRORS)
        .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object'))
        .map((e) => ({
          section: String(e.section ?? 'general').trim().slice(0, 64),
          item: String(e.item ?? 'unknown').trim().slice(0, 128),
          code: String(e.code ?? 'COLLECTION_ERROR').trim().slice(0, 64),
          message: String(e.message ?? 'Collection error recorded by offline collector.')
            .trim()
            .slice(0, 300),
        }))
    : [];

  const primaryIdentifier =
    tenant.tenantDomain ??
    tenant.tenantId ??
    tenant.subscriptionId ??
    tenant.accountId ??
    tenant.projectId ??
    tenant.displayName;

  const platformMetadata: DetectedPlatformMetadata = {
    distribution: tenant.providerDisplayName,
    distributionId: tenant.provider,
    distributionVersion: tenant.environment ?? 'cloud_metadata',
    kernelVersion: scope.runtimeEnforcementVerified
      ? 'Runtime Telemetry Verified'
      : 'Offline Configuration Metadata',
    architecture: 'cloud_tenant',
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
      collectorName: String((rawCollector as Record<string, unknown>).name).trim(),
      collectorVersion: String((rawCollector as Record<string, unknown>).version).trim(),
      collectedAt: collectedDate.toISOString(),
      stale,
      ageHours: Math.round(ageHours * 10) / 10,
      scope,
      tenant,
      platformSupport,
      platformMetadata,
      bundleCollectionErrors,
      modules: rawModules as Record<string, unknown>,
      secretLeakDetected: scrubbed.leaked,
    },
  };
}

export function summarizeCloudM365OfflineBundleValidation(
  snapshot: OfflineSnapshotInput | undefined
): CloudM365BundleValidationSummary {
  const res = parseAndValidateCloudM365OfflineBundle(snapshot);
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
    code: 'CLOUD_M365_BUNDLE_VALIDATED',
    message: `Validated ${b.schemaId}@${b.schemaVersion} (${b.tenant.providerDisplayName} · ${b.tenant.displayName}, ${availableSections.length} section(s)).`,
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
    tenant: {
      provider: b.tenant.provider,
      providerDisplayName: b.tenant.providerDisplayName,
      displayName: b.tenant.displayName,
      tenantId: b.tenant.tenantId,
      tenantDomain: b.tenant.tenantDomain,
      subscriptionId: b.tenant.subscriptionId,
      accountId: b.tenant.accountId,
      projectId: b.tenant.projectId,
      environment: b.tenant.environment,
      region: b.tenant.region,
    },
    availableSections,
    collectionErrorCount: b.bundleCollectionErrors.length,
    secretLeakRedacted: b.secretLeakDetected,
  };
}

export function buildCloudM365SectionEvidence(params: {
  readonly context: AssessmentModuleExecutionContext;
  readonly bundle: ValidatedCloudM365BundleEnvelope;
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
        e.section === 'tenant' ||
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
        'Potential secret, OAuth token, client secret, SAS key, private key, or recovery material was detected in the imported Cloud & Microsoft 365 bundle and automatically redacted before evaluation.',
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
      tenant: params.bundle.tenant,
      platformSupport: params.bundle.platformSupport,
      platformMetadata: params.bundle.platformMetadata,
      section: params.sectionData,
      bundleErrors: params.bundle.bundleCollectionErrors.filter(
        (e) =>
          e.section === params.sectionName ||
          e.section === 'tenant' ||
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
