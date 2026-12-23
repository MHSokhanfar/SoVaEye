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

export const AD_BUNDLE_SCHEMA_ID = 'sovaeye.ad_identity.offline_bundle';
export const AD_BUNDLE_SCHEMA_VERSION = '1.1.0';
export const SUPPORTED_AD_BUNDLE_SCHEMA_VERSIONS: ReadonlySet<string> = new Set([
  '1.0.0',
  '1.1.0',
]);
export const DEFAULT_MAX_AD_BUNDLE_AGE_HOURS = 168; // 7 days

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'schemaId',
  'schemaVersion',
  'collector',
  'collectedAt',
  'scope',
  'executionContext',
  'domain',
  'domainController',
  'collectionErrors',
  'modules',
]);

const ALLOWED_MODULE_SECTION_KEYS = new Set([
  'passwordPolicy',
  'privilegedGroups',
  'kerberosDelegation',
  'kerberosExposure',
  'ldapHardening',
  'adcsTemplates',
  'gpoSysvol',
  'trusts',
  'staleAccountsKrbtgt',
  'idpPolicy',
]);

const ALLOWED_SCOPE_KEYS = new Set([
  'coverageLevel',
  'collectionScopeType',
  'singleDcSnapshot',
  'forestWideClaimSupported',
  'queriedDomainController',
  'queriedDomainDns',
  'forestRootDns',
  'totalDomainControllersInDomain',
  'unsupportedAreas',
  'limitsApplied',
  'truncatedSections',
]);

const ALLOWED_EXECUTION_CONTEXT_KEYS = new Set([
  'isElevatedAdmin',
  'adPowerShellModuleAvailable',
  'groupPolicyModuleAvailable',
  'executedOnDomainController',
  'accountContextType',
  'unavailableDependencies',
]);

const ALLOWED_DOMAIN_KEYS = new Set([
  'dnsRoot',
  'netBiosName',
  'domainMode',
  'forestMode',
  'domainFunctionalLevelNumber',
  'forestFunctionalLevelNumber',
  'pdcEmulator',
  'totalDomainControllers',
  'readOnlyDomainControllers',
]);

const ALLOWED_DC_KEYS = new Set([
  'hostnameIdentifier',
  'isDomainController',
  'osCaption',
  'osVersion',
  'buildNumber',
  'ubr',
  'architecture',
  'siteName',
  'isGlobalCatalog',
  'isReadOnlyDc',
  'roles',
  'ntdsServiceStatus',
  'sysvolReady',
  'netlogonReady',
  'replicationSummary',
]);

// Known Windows Server DC build numbers for transparent lifecycle assessment
export const KNOWN_DC_OS_LIFECYCLE: ReadonlyMap<
  number,
  { readonly displayName: string; readonly lifecycle: 'supported' | 'extended_or_eos' | 'eol'; readonly note: string }
> = new Map([
  [26100, { displayName: 'Windows Server 2025', lifecycle: 'supported', note: 'Supported Windows Server 2025 DC (Build 26100).' }],
  [20348, { displayName: 'Windows Server 2022', lifecycle: 'supported', note: 'Supported Windows Server 2022 LTSC DC (Build 20348).' }],
  [17763, { displayName: 'Windows Server 2019', lifecycle: 'supported', note: 'Supported Windows Server 2019 LTSC DC (Build 17763, Extended Support).' }],
  [14393, { displayName: 'Windows Server 2016', lifecycle: 'extended_or_eos', note: 'Windows Server 2016 DC (Build 14393) is in Extended Support nearing end of life (Jan 2027).' }],
  [9600, { displayName: 'Windows Server 2012 R2', lifecycle: 'eol', note: 'Windows Server 2012 R2 (Build 9600) reached End of Life in October 2023.' }],
  [9200, { displayName: 'Windows Server 2012', lifecycle: 'eol', note: 'Windows Server 2012 (Build 9200) reached End of Life in October 2023.' }],
  [7601, { displayName: 'Windows Server 2008 R2', lifecycle: 'eol', note: 'Windows Server 2008 R2 (Build 7601) reached End of Life in January 2020.' }],
  [6003, { displayName: 'Windows Server 2008', lifecycle: 'eol', note: 'Windows Server 2008 (Build 6003) reached End of Life in January 2020.' }],
]);

export interface AdBundleCollectionErrorRecord {
  readonly section: string;
  readonly item: string;
  readonly code: string;
  readonly message: string;
}

export interface AdBundleScopeMetadata {
  readonly coverageLevel: 'single_domain_controller' | 'domain_member_query' | 'partial_domain';
  readonly collectionScopeType: 'single_dc' | 'multi_dc' | 'domain_wide' | 'partial_domain';
  readonly singleDcSnapshot: boolean;
  readonly forestWideClaimSupported: boolean;
  readonly queriedDomainController: string;
  readonly queriedDomainDns: string;
  readonly forestRootDns: string;
  readonly totalDomainControllersInDomain: number | null;
  readonly unsupportedAreas: readonly string[];
  readonly limitsApplied: {
    readonly maxRecordsPerCategory: number;
    readonly maxOutputBytes: number;
    readonly maxRuntimeSeconds: number;
  };
  readonly truncatedSections: readonly string[];
}

export interface AdBundleExecutionContextMetadata {
  readonly isElevatedAdmin: boolean;
  readonly adPowerShellModuleAvailable: boolean;
  readonly groupPolicyModuleAvailable: boolean;
  readonly executedOnDomainController: boolean;
  readonly accountContextType: string;
  readonly unavailableDependencies: readonly string[];
}

export interface AdBundleDomainMetadata {
  readonly dnsRoot: string;
  readonly netBiosName: string;
  readonly domainMode: string;
  readonly forestMode: string;
  readonly domainFunctionalLevelNumber: number | null;
  readonly forestFunctionalLevelNumber: number | null;
  readonly pdcEmulator: string;
  readonly totalDomainControllers: number | null;
  readonly readOnlyDomainControllers: number | null;
}

export interface AdReplicationSummary {
  readonly collected: boolean;
  readonly partnerCount: number | null;
  readonly failingPartnerCount: number | null;
  readonly lastSyncSuccessCount: number | null;
  readonly errorSummary: string | null;
}

export interface AdBundleDomainControllerMetadata {
  readonly hostnameIdentifier: string;
  readonly isDomainController: boolean;
  readonly osCaption: string;
  readonly osVersion: string;
  readonly buildNumber: number;
  readonly ubr: number | null;
  readonly architecture: string;
  readonly siteName: string;
  readonly isGlobalCatalog: boolean | null;
  readonly isReadOnlyDc: boolean | null;
  readonly roles: readonly string[];
  readonly ntdsServiceStatus: string | null;
  readonly sysvolReady: boolean | null;
  readonly netlogonReady: boolean | null;
  readonly replicationSummary: AdReplicationSummary | null;
}

export interface AdEnvironmentSupportResult {
  readonly supported: boolean;
  readonly dcLifecycle: 'supported' | 'extended_or_eos' | 'eol' | 'unknown';
  readonly dcDisplayName: string;
  readonly dflSupportsFgpp: boolean;
  readonly dflSupportsRbcd: boolean;
  readonly dflSupportsProtectedUsers: boolean;
  readonly isKnownEolDc: boolean;
  readonly supportNote: string;
}

export interface ValidatedAdBundleEnvelope {
  readonly parsedSnapshot: ParsedOfflineSnapshot;
  readonly schemaId: string;
  readonly schemaVersion: string;
  readonly collectorName: string;
  readonly collectorVersion: string;
  readonly collectedAt: string;
  readonly stale: boolean;
  readonly ageHours: number;
  readonly scope: AdBundleScopeMetadata;
  readonly executionContext: AdBundleExecutionContextMetadata;
  readonly domain: AdBundleDomainMetadata;
  readonly domainController: AdBundleDomainControllerMetadata;
  readonly environmentSupport: AdEnvironmentSupportResult;
  readonly platformMetadata: DetectedPlatformMetadata;
  readonly bundleCollectionErrors: readonly AdBundleCollectionErrorRecord[];
  readonly modules: Record<string, unknown>;
  readonly secretLeakDetected: boolean;
}

export interface AdBundleValidationSummary {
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
  readonly scope?: AdBundleScopeMetadata;
  readonly executionContext?: AdBundleExecutionContextMetadata;
  readonly availableSections?: readonly string[];
  readonly collectionErrorCount?: number;
  readonly secretLeakRedacted?: boolean;
}

// Patterns that must NEVER be retained from untrusted Active Directory bundles
const AD_SECRET_LEAK_PATTERNS: readonly RegExp[] = [
  /\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b/g, // NTLM LM:NT hash pair
  /\$krb5(?:tgs|asrep)\$\d+\$[^\s"'`]+/gi, // Kerberoast / AS-REP hash format
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b\d{6}(?:-\d{6}){7}\b/g, // BitLocker 48-digit recovery password
  /\b(?:https?|ldaps?|ftp|sftp):\/\/[^/\s:@]+:[^/\s@]+@/gi, // Inline URL credentials
  /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, // JWT / OAuth token
  /\bBearer\s+[A-Za-z0-9\-._~+/=]{12,}/gi,
  /\bBasic\s+(?!(?:authentication|credentials?|settings?|configuration|hardening|posture|disabled|enabled|digest)\b)[A-Za-z0-9+/=]{12,}/gi,
];

const AD_FORBIDDEN_SECRET_KEYS =
  /^(password|unicodePwd|dBCSPwd|lmPwdHistory|ntPwdHistory|supplementalCredentials|ntlmHash|lmHash|samHash|kerberosTicket|tgt|tgs|krb5cc|privateKey|certificatePrivateKey|privateKeyPem|pfxData|pfxPassword|lsaSecret|dpapiBlob|authToken|sessionToken|accessToken|refreshToken|idToken|clientSecret|client_secret|secretValue|cpassword|cpasswordValue|logonHistory|fullLogonHistory|rawEventLog|recoveryPassword|recoveryKey|krbtgtHash|aesKey)$/i;

export function scrubAdSensitiveContent(text: string): { scrubbed: string; leaked: boolean } {
  let leaked = false;
  let result = text;
  for (const pattern of AD_SECRET_LEAK_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(result)) {
      leaked = true;
      pattern.lastIndex = 0;
      result = result.replace(pattern, '[REDACTED_SENSITIVE_MATERIAL]');
    }
  }
  return { scrubbed: result, leaked };
}

export function scrubObjectForAdSecrets(
  value: unknown,
  depth = 0
): { value: unknown; leaked: boolean } {
  if (depth > 16 || value === null || value === undefined) {
    return { value, leaked: false };
  }
  if (typeof value === 'string') {
    const res = scrubAdSensitiveContent(value);
    return { value: res.scrubbed, leaked: res.leaked };
  }
  if (Array.isArray(value)) {
    let leaked = false;
    const out = value.map((item) => {
      const r = scrubObjectForAdSecrets(item, depth + 1);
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
      if (AD_FORBIDDEN_SECRET_KEYS.test(k)) {
        leaked = true;
        out[k] = '[REDACTED_SENSITIVE_MATERIAL]';
        continue;
      }
      const r = scrubObjectForAdSecrets(v, depth + 1);
      if (r.leaked) leaked = true;
      out[k] = r.value;
    }
    return { value: out, leaked };
  }
  return { value, leaked: false };
}

/**
 * Normalizes Active Directory Domain Functional Level into numeric AD DS level:
 * 2=2003, 3=2008, 4=2008R2, 5=2012, 6=2012R2, 7=2016, 10=2025
 */
export function parseFunctionalLevelNumber(mode: string, explicitNum: number | null): number | null {
  if (typeof explicitNum === 'number' && Number.isFinite(explicitNum) && explicitNum >= 0) {
    return Math.floor(explicitNum);
  }
  const m = mode.toLowerCase();
  if (m.includes('2025')) return 10;
  if (m.includes('2016')) return 7;
  if (m.includes('2012r2') || m.includes('2012 r2')) return 6;
  if (m.includes('2012')) return 5;
  if (m.includes('2008r2') || m.includes('2008 r2')) return 4;
  if (m.includes('2008')) return 3;
  if (m.includes('2003')) return 2;
  return null;
}

export function evaluateAdEnvironmentSupport(
  domain: AdBundleDomainMetadata,
  dc: AdBundleDomainControllerMetadata
): AdEnvironmentSupportResult {
  const dflNum = parseFunctionalLevelNumber(domain.domainMode, domain.domainFunctionalLevelNumber);
  const dcSpec = KNOWN_DC_OS_LIFECYCLE.get(dc.buildNumber);
  const dcDisplayName =
    dcSpec?.displayName ||
    (dc.osCaption && dc.osCaption !== 'Unknown' ? dc.osCaption : 'Unknown Domain Controller OS');
  const dcLifecycle = dcSpec?.lifecycle ?? 'unknown';
  const isKnownEolDc = dcLifecycle === 'eol';

  // Feature support thresholds in AD DS:
  // - FGPP (PSOs): DFL >= 3 (Windows Server 2008)
  // - RBCD: DFL >= 5 (Windows Server 2012)
  // - Protected Users group: DFL >= 6 (Windows Server 2012 R2)
  const dflSupportsFgpp = dflNum === null ? true : dflNum >= 3;
  const dflSupportsRbcd = dflNum === null ? true : dflNum >= 5;
  const dflSupportsProtectedUsers = dflNum === null ? true : dflNum >= 6;

  const isLegacyDfl = dflNum !== null && dflNum < 6;
  const supported = !isKnownEolDc && !isLegacyDfl && dcLifecycle !== 'unknown';

  const notes: string[] = [];
  if (dcSpec) {
    notes.push(dcSpec.note);
  } else if (dc.buildNumber > 0) {
    notes.push(`Unrecognized Domain Controller OS build ${dc.buildNumber}; verify Windows Server lifecycle support.`);
  } else {
    notes.push('Domain Controller OS build metadata was not collected (collector may have executed from a non-DC host).');
  }
  if (domain.domainMode) {
    notes.push(`Domain Functional Level: ${domain.domainMode}${isLegacyDfl ? ' (Legacy — upgrade to 2016+ recommended)' : ''}.`);
  }
  if (domain.forestMode) {
    notes.push(`Forest Functional Level: ${domain.forestMode}.`);
  }

  return {
    supported,
    dcLifecycle,
    dcDisplayName,
    dflSupportsFgpp,
    dflSupportsRbcd,
    dflSupportsProtectedUsers,
    isKnownEolDc,
    supportNote: notes.join(' '),
  };
}

export type AdBundleParseResult =
  | { readonly ok: true; readonly bundle: ValidatedAdBundleEnvelope }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
      readonly errors: readonly string[];
    };

export function parseAndValidateAdOfflineBundle(
  snapshot: OfflineSnapshotInput | undefined,
  options: { readonly now?: Date; readonly maxBundleAgeHours?: number } = {}
): AdBundleParseResult {
  if (!snapshot || typeof snapshot.rawContent !== 'string' || !snapshot.rawContent.trim()) {
    return {
      ok: false,
      code: 'MISSING_OFFLINE_BUNDLE',
      message: 'An Active Directory offline evidence bundle JSON payload is required.',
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
      message: 'Failed to validate Active Directory offline snapshot payload.',
      errors: ['Malformed or unreadable offline snapshot payload.'],
    };
  }

  if (parsedSnapshot.format !== 'json') {
    return {
      ok: false,
      code: 'UNSUPPORTED_AD_BUNDLE_FORMAT',
      message: `Active Directory offline assessment requires JSON format (received '${parsedSnapshot.format}').`,
      errors: ['Provide the JSON file produced by collectors/ad/sovaeye-ad-collector.ps1.'],
    };
  }

  const rawData = parsedSnapshot.structuredData;
  if (!rawData || typeof rawData !== 'object' || Array.isArray(rawData)) {
    return {
      ok: false,
      code: 'INVALID_AD_BUNDLE_STRUCTURE',
      message: 'Active Directory offline bundle root must be a JSON object.',
      errors: ['Bundle root is not a JSON object.'],
    };
  }

  const scrubbed = scrubObjectForAdSecrets(rawData);
  const data = scrubbed.value as Record<string, unknown>;
  const errors: string[] = [];

  // Cross-platform rejection check before generic key errors for clear diagnostics
  const schemaId = typeof data.schemaId === 'string' ? data.schemaId.trim() : '';
  if (schemaId && schemaId !== AD_BUNDLE_SCHEMA_ID) {
    return {
      ok: false,
      code: 'CROSS_PLATFORM_BUNDLE_REJECTED',
      message: `Bundle schemaId '${schemaId}' is not an Active Directory & Identity bundle. Expected '${AD_BUNDLE_SCHEMA_ID}'.`,
      errors: [
        `Unsupported bundle schemaId '${schemaId}'. Expected '${AD_BUNDLE_SCHEMA_ID}'.`,
      ],
    };
  }

  const unknownTopKeys = Object.keys(data).filter((k) => !ALLOWED_TOP_LEVEL_KEYS.has(k));
  if (unknownTopKeys.length > 0) {
    errors.push(`Unexpected top-level property(ies) in AD bundle: ${unknownTopKeys.join(', ')}.`);
  }

  if (schemaId !== AD_BUNDLE_SCHEMA_ID) {
    errors.push(
      `Unsupported bundle schemaId '${schemaId || '(missing)'}'. Expected '${AD_BUNDLE_SCHEMA_ID}'.`
    );
  }

  const schemaVersion = typeof data.schemaVersion === 'string' ? data.schemaVersion.trim() : '';
  if (!SUPPORTED_AD_BUNDLE_SCHEMA_VERSIONS.has(schemaVersion)) {
    errors.push(
      `Unsupported AD bundle schemaVersion '${schemaVersion || '(missing)'}'. Supported version(s): ${Array.from(SUPPORTED_AD_BUNDLE_SCHEMA_VERSIONS).join(', ')}.`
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
    errors.push('scope metadata object is required to define DC vs domain/forest coverage boundaries.');
  } else {
    const badScopeKeys = Object.keys(rawScope).filter((k) => !ALLOWED_SCOPE_KEYS.has(k));
    if (badScopeKeys.length > 0) {
      errors.push(`Unexpected scope metadata property(ies): ${badScopeKeys.join(', ')}.`);
    }
    if (rawScope.forestWideClaimSupported === true) {
      errors.push('scope.forestWideClaimSupported must be false for single-domain/DC offline bundles.');
    }
  }

  const rawExecCtx = data.executionContext as Record<string, unknown> | undefined;
  if (!rawExecCtx || typeof rawExecCtx !== 'object' || Array.isArray(rawExecCtx)) {
    errors.push('executionContext metadata object is required.');
  } else {
    const badExecKeys = Object.keys(rawExecCtx).filter((k) => !ALLOWED_EXECUTION_CONTEXT_KEYS.has(k));
    if (badExecKeys.length > 0) {
      errors.push(`Unexpected executionContext property(ies): ${badExecKeys.join(', ')}.`);
    }
  }

  const rawDomain = data.domain as Record<string, unknown> | undefined;
  if (!rawDomain || typeof rawDomain !== 'object' || Array.isArray(rawDomain)) {
    errors.push('domain metadata object is required.');
  } else {
    const badDomKeys = Object.keys(rawDomain).filter((k) => !ALLOWED_DOMAIN_KEYS.has(k));
    if (badDomKeys.length > 0) {
      errors.push(`Unexpected domain metadata property(ies): ${badDomKeys.join(', ')}.`);
    }
    if (typeof rawDomain.dnsRoot !== 'string' || !rawDomain.dnsRoot.trim() || rawDomain.dnsRoot.length > 128) {
      errors.push('domain.dnsRoot must be a non-empty string (<= 128 chars).');
    }
  }

  const rawDc = data.domainController as Record<string, unknown> | undefined;
  if (!rawDc || typeof rawDc !== 'object' || Array.isArray(rawDc)) {
    errors.push('domainController metadata object is required.');
  } else {
    const badDcKeys = Object.keys(rawDc).filter((k) => !ALLOWED_DC_KEYS.has(k));
    if (badDcKeys.length > 0) {
      errors.push(`Unexpected domainController metadata property(ies): ${badDcKeys.join(', ')}.`);
    }
    if (
      typeof rawDc.hostnameIdentifier !== 'string' ||
      !rawDc.hostnameIdentifier.trim() ||
      rawDc.hostnameIdentifier.length > 128
    ) {
      errors.push('domainController.hostnameIdentifier must be a non-empty string (<= 128 chars).');
    }
  }

  const rawModules = data.modules as Record<string, unknown> | undefined;
  if (!rawModules || typeof rawModules !== 'object' || Array.isArray(rawModules)) {
    errors.push('modules object is required.');
  } else {
    const unknownSections = Object.keys(rawModules).filter((k) => !ALLOWED_MODULE_SECTION_KEYS.has(k));
    if (unknownSections.length > 0) {
      errors.push(`Unexpected module section(s) in AD bundle: ${unknownSections.join(', ')}.`);
    }
  }

  if (errors.length > 0 || !rawScope || !rawExecCtx || !rawDomain || !rawDc || !rawModules || !rawCollector) {
    return {
      ok: false,
      code: 'INVALID_AD_BUNDLE_SCHEMA',
      message: errors.join(' '),
      errors,
    };
  }

  const rawCoverage = String(rawScope.coverageLevel ?? 'single_domain_controller').trim();
  const coverageLevel: AdBundleScopeMetadata['coverageLevel'] =
    rawCoverage === 'domain_member_query' || rawCoverage === 'partial_domain'
      ? rawCoverage
      : 'single_domain_controller';

  const rawLimits = (rawScope.limitsApplied && typeof rawScope.limitsApplied === 'object'
    ? rawScope.limitsApplied
    : {}) as Record<string, unknown>;

  const rawCovType = String(rawScope.collectionScopeType ?? '').trim();
  const collectionScopeType: AdBundleScopeMetadata['collectionScopeType'] =
    rawCovType === 'multi_dc' || rawCovType === 'domain_wide' || rawCovType === 'partial_domain'
      ? rawCovType
      : coverageLevel === 'domain_member_query'
        ? 'partial_domain'
        : 'single_dc';

  const scope: AdBundleScopeMetadata = {
    coverageLevel,
    collectionScopeType,
    singleDcSnapshot: rawScope.singleDcSnapshot !== false,
    forestWideClaimSupported: false,
    queriedDomainController: String(rawScope.queriedDomainController ?? rawDc.hostnameIdentifier).trim().slice(0, 128),
    queriedDomainDns: String(rawScope.queriedDomainDns ?? rawDomain.dnsRoot).trim().slice(0, 128),
    forestRootDns: String(rawScope.forestRootDns ?? rawDomain.dnsRoot).trim().slice(0, 128),
    totalDomainControllersInDomain:
      typeof rawScope.totalDomainControllersInDomain === 'number' && Number.isFinite(rawScope.totalDomainControllersInDomain)
        ? Math.max(0, Math.floor(rawScope.totalDomainControllersInDomain))
        : null,
    unsupportedAreas: Array.isArray(rawScope.unsupportedAreas)
      ? rawScope.unsupportedAreas.filter((s): s is string => typeof s === 'string').slice(0, 30)
      : [],
    limitsApplied: {
      maxRecordsPerCategory:
        typeof rawLimits.maxRecordsPerCategory === 'number' && Number.isFinite(rawLimits.maxRecordsPerCategory)
          ? Math.min(500, Math.max(1, Math.floor(rawLimits.maxRecordsPerCategory)))
          : 250,
      maxOutputBytes:
        typeof rawLimits.maxOutputBytes === 'number' && Number.isFinite(rawLimits.maxOutputBytes)
          ? Math.min(512 * 1024, Math.max(1024, Math.floor(rawLimits.maxOutputBytes)))
          : 480 * 1024,
      maxRuntimeSeconds:
        typeof rawLimits.maxRuntimeSeconds === 'number' && Number.isFinite(rawLimits.maxRuntimeSeconds)
          ? Math.min(300, Math.max(10, Math.floor(rawLimits.maxRuntimeSeconds)))
          : 120,
    },
    truncatedSections: Array.isArray(rawScope.truncatedSections)
      ? rawScope.truncatedSections.filter((s): s is string => typeof s === 'string').slice(0, 20)
      : [],
  };

  const executionContext: AdBundleExecutionContextMetadata = {
    isElevatedAdmin: Boolean(rawExecCtx.isElevatedAdmin),
    adPowerShellModuleAvailable: Boolean(rawExecCtx.adPowerShellModuleAvailable),
    groupPolicyModuleAvailable: Boolean(rawExecCtx.groupPolicyModuleAvailable),
    executedOnDomainController: Boolean(rawExecCtx.executedOnDomainController),
    accountContextType:
      typeof rawExecCtx.accountContextType === 'string' && rawExecCtx.accountContextType.trim()
        ? rawExecCtx.accountContextType.trim().slice(0, 48)
        : 'unknown',
    unavailableDependencies: Array.isArray(rawExecCtx.unavailableDependencies)
      ? rawExecCtx.unavailableDependencies.filter((s): s is string => typeof s === 'string').slice(0, 30)
      : [],
  };

  const domainMode = typeof rawDomain.domainMode === 'string' ? rawDomain.domainMode.trim().slice(0, 80) : '';
  const forestMode = typeof rawDomain.forestMode === 'string' ? rawDomain.forestMode.trim().slice(0, 80) : '';
  const domain: AdBundleDomainMetadata = {
    dnsRoot: String(rawDomain.dnsRoot).trim().slice(0, 128),
    netBiosName:
      typeof rawDomain.netBiosName === 'string' ? rawDomain.netBiosName.trim().slice(0, 64) : '',
    domainMode,
    forestMode,
    domainFunctionalLevelNumber: parseFunctionalLevelNumber(
      domainMode,
      typeof rawDomain.domainFunctionalLevelNumber === 'number' ? rawDomain.domainFunctionalLevelNumber : null
    ),
    forestFunctionalLevelNumber: parseFunctionalLevelNumber(
      forestMode,
      typeof rawDomain.forestFunctionalLevelNumber === 'number' ? rawDomain.forestFunctionalLevelNumber : null
    ),
    pdcEmulator:
      typeof rawDomain.pdcEmulator === 'string' ? rawDomain.pdcEmulator.trim().slice(0, 128) : '',
    totalDomainControllers:
      typeof rawDomain.totalDomainControllers === 'number' && Number.isFinite(rawDomain.totalDomainControllers)
        ? Math.max(0, Math.floor(rawDomain.totalDomainControllers))
        : scope.totalDomainControllersInDomain,
    readOnlyDomainControllers:
      typeof rawDomain.readOnlyDomainControllers === 'number' && Number.isFinite(rawDomain.readOnlyDomainControllers)
        ? Math.max(0, Math.floor(rawDomain.readOnlyDomainControllers))
        : null,
  };

  const rawRepl = rawDc.replicationSummary as Record<string, unknown> | null | undefined;
  const replicationSummary: AdReplicationSummary | null =
    rawRepl && typeof rawRepl === 'object' && !Array.isArray(rawRepl)
      ? {
          collected: Boolean(rawRepl.collected),
          partnerCount:
            typeof rawRepl.partnerCount === 'number' && Number.isFinite(rawRepl.partnerCount)
              ? Math.max(0, Math.floor(rawRepl.partnerCount))
              : null,
          failingPartnerCount:
            typeof rawRepl.failingPartnerCount === 'number' && Number.isFinite(rawRepl.failingPartnerCount)
              ? Math.max(0, Math.floor(rawRepl.failingPartnerCount))
              : null,
          lastSyncSuccessCount:
            typeof rawRepl.lastSyncSuccessCount === 'number' && Number.isFinite(rawRepl.lastSyncSuccessCount)
              ? Math.max(0, Math.floor(rawRepl.lastSyncSuccessCount))
              : null,
          errorSummary:
            typeof rawRepl.errorSummary === 'string' && rawRepl.errorSummary.trim()
              ? rawRepl.errorSummary.trim().slice(0, 240)
              : null,
        }
      : null;

  const domainController: AdBundleDomainControllerMetadata = {
    hostnameIdentifier: String(rawDc.hostnameIdentifier).trim().slice(0, 128),
    isDomainController: Boolean(rawDc.isDomainController),
    osCaption:
      typeof rawDc.osCaption === 'string' && rawDc.osCaption.trim()
        ? rawDc.osCaption.trim().slice(0, 128)
        : 'Unknown',
    osVersion:
      typeof rawDc.osVersion === 'string' ? rawDc.osVersion.trim().slice(0, 64) : '',
    buildNumber:
      typeof rawDc.buildNumber === 'number' && Number.isFinite(rawDc.buildNumber) && rawDc.buildNumber >= 0
        ? Math.floor(rawDc.buildNumber)
        : 0,
    ubr:
      typeof rawDc.ubr === 'number' && Number.isFinite(rawDc.ubr) && rawDc.ubr >= 0
        ? Math.floor(rawDc.ubr)
        : null,
    architecture:
      typeof rawDc.architecture === 'string' && rawDc.architecture.trim()
        ? rawDc.architecture.trim().slice(0, 32)
        : '64-bit',
    siteName:
      typeof rawDc.siteName === 'string' ? rawDc.siteName.trim().slice(0, 64) : '',
    isGlobalCatalog: typeof rawDc.isGlobalCatalog === 'boolean' ? rawDc.isGlobalCatalog : null,
    isReadOnlyDc: typeof rawDc.isReadOnlyDc === 'boolean' ? rawDc.isReadOnlyDc : null,
    roles: Array.isArray(rawDc.roles)
      ? rawDc.roles.filter((r): r is string => typeof r === 'string').slice(0, 10)
      : [],
    ntdsServiceStatus:
      typeof rawDc.ntdsServiceStatus === 'string' && rawDc.ntdsServiceStatus.trim()
        ? rawDc.ntdsServiceStatus.trim().slice(0, 32)
        : null,
    sysvolReady: typeof rawDc.sysvolReady === 'boolean' ? rawDc.sysvolReady : null,
    netlogonReady: typeof rawDc.netlogonReady === 'boolean' ? rawDc.netlogonReady : null,
    replicationSummary,
  };

  const environmentSupport = evaluateAdEnvironmentSupport(domain, domainController);
  const ageHours = Math.max(0, (now.getTime() - collectedDate.getTime()) / (1000 * 60 * 60));
  const maxAge = options.maxBundleAgeHours ?? DEFAULT_MAX_AD_BUNDLE_AGE_HOURS;
  const stale = ageHours > maxAge;

  const bundleCollectionErrors: AdBundleCollectionErrorRecord[] = Array.isArray(data.collectionErrors)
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

  const platformMetadata: DetectedPlatformMetadata = {
    distribution: `Active Directory (${domain.dnsRoot}) · ${environmentSupport.dcDisplayName}`,
    distributionId: domain.domainMode || 'ad_ds',
    distributionVersion: domain.domainMode || 'Unknown DFL',
    kernelVersion:
      domainController.buildNumber > 0
        ? `Build ${domainController.buildNumber}${domainController.ubr !== null ? `.${domainController.ubr}` : ''}`
        : 'DC OS build uncollected',
    architecture: domainController.architecture,
    hostIdentifier: `${domainController.hostnameIdentifier} (${domain.dnsRoot})`,
    supportedDistribution: environmentSupport.supported,
    supportNote: environmentSupport.supportNote,
  };

  return {
    ok: true,
    bundle: {
      parsedSnapshot,
      schemaId,
      schemaVersion,
      collectorName: String(rawCollector.name).trim(),
      collectorVersion: String(rawCollector.version).trim(),
      collectedAt: collectedDate.toISOString(),
      stale,
      ageHours: Math.round(ageHours * 10) / 10,
      scope,
      executionContext,
      domain,
      domainController,
      environmentSupport,
      platformMetadata,
      bundleCollectionErrors,
      modules: rawModules,
      secretLeakDetected: scrubbed.leaked,
    },
  };
}

export function summarizeAdOfflineBundleValidation(
  snapshot: OfflineSnapshotInput | undefined
): AdBundleValidationSummary {
  const res = parseAndValidateAdOfflineBundle(snapshot);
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
    code: 'AD_BUNDLE_VALIDATED',
    message: `Validated ${b.schemaId}@${b.schemaVersion} for domain ${b.domain.dnsRoot} via ${b.domainController.hostnameIdentifier} (${b.scope.coverageLevel}).`,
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
    executionContext: b.executionContext,
    availableSections,
    collectionErrorCount: b.bundleCollectionErrors.length,
    secretLeakRedacted: b.secretLeakDetected,
  };
}

export function buildAdSectionEvidence(params: {
  readonly context: AssessmentModuleExecutionContext;
  readonly bundle: ValidatedAdBundleEnvelope;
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
        e.section === 'domain' ||
        e.section === 'domainController' ||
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
        'Potential secret or prohibited credential material (NTLM hash, Kerberos ticket/hash, private key, password attribute, or logon history) was detected in the imported Active Directory bundle and automatically redacted before evaluation.',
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
      executionContext: params.bundle.executionContext,
      domain: params.bundle.domain,
      domainController: params.bundle.domainController,
      environmentSupport: params.bundle.environmentSupport,
      platformMetadata: params.bundle.platformMetadata,
      section: params.sectionData,
      bundleErrors: params.bundle.bundleCollectionErrors.filter(
        (e) =>
          e.section === params.sectionName ||
          e.section === 'domain' ||
          e.section === 'domainController' ||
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
