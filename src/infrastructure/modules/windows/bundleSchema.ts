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

export const WINDOWS_BUNDLE_SCHEMA_ID = 'sovaeye.windows.offline_bundle';
export const WINDOWS_BUNDLE_SCHEMA_VERSION = '1.2.0';
export const SUPPORTED_WINDOWS_BUNDLE_SCHEMA_VERSIONS: ReadonlySet<string> = new Set([
  '1.0.0',
  '1.1.0',
  '1.2.0',
]);
export const DEFAULT_MAX_WINDOWS_BUNDLE_AGE_HOURS = 168; // 7 days

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'schemaId',
  'schemaVersion',
  'collector',
  'collectedAt',
  'host',
  'collectionErrors',
  'modules',
]);

const ALLOWED_MODULE_SECTION_KEYS = new Set([
  'patch',
  'accounts',
  'defender',
  'firewall',
  'bitlocker',
  'smb',
  'audit',
  'powershell',
  'lsa',
  'services',
  'winrm',
  'rdp',
]);

const ALLOWED_HOST_KEYS = new Set([
  'hostnameIdentifier',
  'caption',
  'editionId',
  'productType',
  'displayVersion',
  'releaseId',
  'version',
  'buildNumber',
  'ubr',
  'architecture',
  'domainRole',
  'partOfDomain',
  'isElevatedAdmin',
]);

export type WindowsOsFamily = 'windows_server' | 'windows_client' | 'unsupported';
export type WindowsLifecycleState = 'supported' | 'extended_or_eos' | 'eol' | 'unsupported';

export interface SupportedWindowsReleaseSpec {
  readonly id: string;
  readonly displayName: string;
  readonly family: Exclude<WindowsOsFamily, 'unsupported'>;
  readonly buildNumber: number;
  readonly displayVersions?: readonly string[];
  readonly lifecycle: WindowsLifecycleState;
  readonly lifecycleNote: string;
}

/**
 * Explicitly verified Windows Server & Client builds for Stage 8D.1.
 * Unsupported or legacy EOL builds are flagged transparently rather than guessed.
 */
export const SUPPORTED_WINDOWS_RELEASES: readonly SupportedWindowsReleaseSpec[] = [
  {
    id: 'win_server_2025',
    displayName: 'Windows Server 2025',
    family: 'windows_server',
    buildNumber: 26100,
    lifecycle: 'supported',
    lifecycleNote: 'Supported Windows Server 2025 (Build 26100).',
  },
  {
    id: 'win_server_2022',
    displayName: 'Windows Server 2022',
    family: 'windows_server',
    buildNumber: 20348,
    lifecycle: 'supported',
    lifecycleNote: 'Supported Windows Server 2022 LTSC (Build 20348).',
  },
  {
    id: 'win_server_2019',
    displayName: 'Windows Server 2019',
    family: 'windows_server',
    buildNumber: 17763,
    lifecycle: 'supported',
    lifecycleNote: 'Supported Windows Server 2019 LTSC (Build 17763, Extended Support).',
  },
  {
    id: 'win11_24h2',
    displayName: 'Windows 11 24H2',
    family: 'windows_client',
    buildNumber: 26100,
    displayVersions: ['24H2'],
    lifecycle: 'supported',
    lifecycleNote: 'Supported Windows 11 24H2 (Build 26100).',
  },
  {
    id: 'win11_23h2',
    displayName: 'Windows 11 23H2',
    family: 'windows_client',
    buildNumber: 22631,
    displayVersions: ['23H2'],
    lifecycle: 'supported',
    lifecycleNote: 'Supported Windows 11 23H2 (Build 22631).',
  },
  {
    id: 'win11_22h2',
    displayName: 'Windows 11 22H2',
    family: 'windows_client',
    buildNumber: 22621,
    displayVersions: ['22H2'],
    lifecycle: 'extended_or_eos',
    lifecycleNote:
      'Windows 11 22H2 (Build 22621) reached end of servicing for Home/Pro; verify Enterprise/Education lifecycle.',
  },
  {
    id: 'win10_22h2',
    displayName: 'Windows 10 22H2',
    family: 'windows_client',
    buildNumber: 19045,
    displayVersions: ['22H2'],
    lifecycle: 'extended_or_eos',
    lifecycleNote:
      'Windows 10 22H2 (Build 19045) reached standard end of support in October 2025 unless enrolled in ESU or LTSC.',
  },
];

// Known legacy/EOL Windows build numbers explicitly identified for lifecycle findings
export const KNOWN_EOL_WINDOWS_BUILDS: ReadonlyMap<number, string> = new Map([
  [7601, 'Windows 7 / Windows Server 2008 R2 (EOL)'],
  [9200, 'Windows 8 / Windows Server 2012 (EOL)'],
  [9600, 'Windows 8.1 / Windows Server 2012 R2 (EOL)'],
  [10240, 'Windows 10 1507 (EOL)'],
  [10586, 'Windows 10 1511 (EOL)'],
  [14393, 'Windows 10 1607 / Windows Server 2016 (Approaching/Extended Servicing — verify SKU)'],
  [15063, 'Windows 10 1703 (EOL)'],
  [16299, 'Windows 10 1709 (EOL)'],
  [17134, 'Windows 10 1803 (EOL)'],
  [18362, 'Windows 10 1903 (EOL)'],
  [18363, 'Windows 10 1909 (EOL)'],
  [19041, 'Windows 10 2004 (EOL)'],
  [19042, 'Windows 10 20H2 (EOL)'],
  [19043, 'Windows 10 21H1 (EOL)'],
  [19044, 'Windows 10 21H2 (EOL for non-LTSC)'],
  [22000, 'Windows 11 21H2 (EOL)'],
]);

export interface WindowsBundleCollectionErrorRecord {
  readonly section: string;
  readonly item: string;
  readonly code: string;
  readonly message: string;
}

export interface WindowsHostIdentity {
  readonly hostnameIdentifier: string;
  readonly caption: string;
  readonly editionId: string;
  readonly productType: 'Workstation' | 'Server' | 'DomainController' | 'Unknown';
  readonly displayVersion: string;
  readonly releaseId: string;
  readonly version: string;
  readonly buildNumber: number;
  readonly ubr: number | null;
  readonly architecture: string;
  readonly domainRole: string;
  readonly partOfDomain: boolean;
  readonly isElevatedAdmin: boolean;
}

export interface WindowsVersionSupportResult {
  readonly supported: boolean;
  readonly family: WindowsOsFamily;
  readonly releaseId: string;
  readonly displayName: string;
  readonly buildString: string;
  readonly lifecycle: WindowsLifecycleState;
  readonly isKnownEol: boolean;
  readonly supportNote: string;
}

export interface ValidatedWindowsBundleEnvelope {
  readonly parsedSnapshot: ParsedOfflineSnapshot;
  readonly schemaId: string;
  readonly schemaVersion: string;
  readonly collectorName: string;
  readonly collectorVersion: string;
  readonly collectedAt: string;
  readonly stale: boolean;
  readonly ageHours: number;
  readonly host: WindowsHostIdentity;
  readonly versionSupport: WindowsVersionSupportResult;
  readonly platformMetadata: DetectedPlatformMetadata;
  readonly bundleCollectionErrors: readonly WindowsBundleCollectionErrorRecord[];
  readonly modules: Record<string, unknown>;
  readonly secretLeakDetected: boolean;
}

export interface WindowsBundleValidationSummary {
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
  readonly availableSections?: readonly string[];
  readonly collectionErrorCount?: number;
  readonly secretLeakRedacted?: boolean;
}

// Patterns that must NEVER be retained from untrusted Windows bundles
const WINDOWS_SECRET_LEAK_PATTERNS: readonly RegExp[] = [
  /\b\d{6}(?:-\d{6}){7}\b/g, // BitLocker 48-digit recovery password
  /\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b/g, // NTLM LM:NT hash pair
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b(?:https?|ftp|sftp):\/\/[^/\s:@]+:[^/\s@]+@/gi, // Inline URL credentials
  /\b(?:Bearer|Basic)\s+[A-Za-z0-9\-._~+/=]{12,}/gi,
];

export function scrubWindowsSensitiveContent(text: string): { scrubbed: string; leaked: boolean } {
  let leaked = false;
  let result = text;
  for (const pattern of WINDOWS_SECRET_LEAK_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(result)) {
      leaked = true;
      pattern.lastIndex = 0;
      result = result.replace(pattern, '[REDACTED_SENSITIVE_MATERIAL]');
    }
  }
  return { scrubbed: result, leaked };
}

export function scrubObjectForWindowsSecrets(
  value: unknown,
  depth = 0
): { value: unknown; leaked: boolean } {
  if (depth > 16 || value === null || value === undefined) {
    return { value, leaked: false };
  }
  if (typeof value === 'string') {
    const res = scrubWindowsSensitiveContent(value);
    return { value: res.scrubbed, leaked: res.leaked };
  }
  if (Array.isArray(value)) {
    let leaked = false;
    const out = value.map((item) => {
      const r = scrubObjectForWindowsSecrets(item, depth + 1);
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
      // Defensive: if an untrusted bundle tries to sneak secret/credential/history/private-key fields, strip immediately
      if (
        /^(recoveryPassword|recoveryKey|ntlmHash|lmHash|samHash|kerberosTicket|privateKey|certificatePrivateKey|privateKeyPem|pfxData|pfxPassword|secretValue|authToken|sessionToken|winrmPassword|rdpPassword|credSspSecret|commandHistory|scriptContent|transcriptContent|lsaSecret|dpapiBlob)$/i.test(
          k
        )
      ) {
        leaked = true;
        out[k] = '[REDACTED_SENSITIVE_MATERIAL]';
        continue;
      }
      const r = scrubObjectForWindowsSecrets(v, depth + 1);
      if (r.leaked) leaked = true;
      out[k] = r.value;
    }
    return { value: out, leaked };
  }
  return { value, leaked: false };
}

export function evaluateWindowsVersionSupport(host: WindowsHostIdentity): WindowsVersionSupportResult {
  const build = host.buildNumber;
  const buildString =
    build > 0 ? `${build}${host.ubr !== null ? `.${host.ubr}` : ''}` : 'unknown';
  const captionLower = host.caption.toLowerCase();
  const isServer =
    host.productType === 'Server' ||
    host.productType === 'DomainController' ||
    captionLower.includes('server');
  const family: WindowsOsFamily =
    host.productType === 'Unknown' && !captionLower.includes('windows')
      ? 'unsupported'
      : isServer
        ? 'windows_server'
        : 'windows_client';

  const displayName =
    host.caption && host.caption !== 'Unknown Windows'
      ? `${host.caption}${host.displayVersion ? ` (${host.displayVersion})` : ''}`
      : `Windows Build ${buildString}`;

  if (build <= 0) {
    return {
      supported: false,
      family: 'unsupported',
      releaseId: 'unknown',
      displayName,
      buildString,
      lifecycle: 'unsupported',
      isKnownEol: false,
      supportNote:
        'Windows build number is missing or invalid; OS-specific controls cannot be reliably applied.',
    };
  }

  // Match explicitly verified releases by family + buildNumber
  const matched = SUPPORTED_WINDOWS_RELEASES.find(
    (spec) => spec.family === family && spec.buildNumber === build
  );

  if (matched) {
    return {
      supported: true,
      family: matched.family,
      releaseId: matched.id,
      displayName,
      buildString,
      lifecycle: matched.lifecycle,
      isKnownEol: false,
      supportNote: matched.lifecycleNote,
    };
  }

  const eolNote = KNOWN_EOL_WINDOWS_BUILDS.get(build);
  if (eolNote) {
    // Server 2016 (14393) is extended support rather than fully EOL if server SKU
    const isServer2016 = build === 14393 && family === 'windows_server';
    return {
      supported: false,
      family,
      releaseId: `legacy_build_${build}`,
      displayName,
      buildString,
      lifecycle: isServer2016 ? 'extended_or_eos' : 'eol',
      isKnownEol: !isServer2016,
      supportNote: `${eolNote}. Outside Stage 8D verified baseline matrix (Windows Server 2019/2022/2025, Windows 10 22H2, Windows 11 22H2/23H2/24H2).`,
    };
  }

  return {
    supported: false,
    family: 'unsupported',
    releaseId: `unverified_build_${build}`,
    displayName,
    buildString,
    lifecycle: 'unsupported',
    isKnownEol: false,
    supportNote: `Windows build '${buildString}' (${host.caption}) is outside the explicitly verified Stage 8D matrix (Windows Server 2019/2022/2025, Windows 10 22H2, Windows 11 22H2/23H2/24H2).`,
  };
}

/**
 * Validates an untrusted offline Windows evidence bundle through Stage 8A's hardened
 * `validateAndParseOfflineSnapshot()` parser and enforces strict v1.0.0 schema constraints.
 */
export function parseAndValidateWindowsOfflineBundle(
  snapshot: OfflineSnapshotInput | undefined,
  options: { readonly maxBundleAgeHours?: number; readonly now?: Date } = {}
):
  | { readonly ok: true; readonly bundle: ValidatedWindowsBundleEnvelope }
  | { readonly ok: false; readonly code: string; readonly message: string; readonly errors: readonly string[] } {
  if (!snapshot) {
    return {
      ok: false,
      code: 'OFFLINE_BUNDLE_REQUIRED',
      message: 'An offline Windows evidence bundle JSON payload is required for assessment.',
      errors: ['No offlineSnapshot payload was provided.'],
    };
  }

  let parsedSnapshot: ParsedOfflineSnapshot;
  try {
    parsedSnapshot = validateAndParseOfflineSnapshot(snapshot);
  } catch (err) {
    const code =
      err instanceof OfflineSnapshotValidationError ? err.code : 'INVALID_OFFLINE_SNAPSHOT';
    const message =
      err instanceof OfflineSnapshotValidationError
        ? err.message
        : 'Offline Windows evidence bundle failed safety validation.';
    return { ok: false, code, message, errors: [message] };
  }

  if (parsedSnapshot.format !== 'json') {
    return {
      ok: false,
      code: 'INVALID_BUNDLE_FORMAT',
      message: 'Windows offline evidence bundles must be UTF-8 JSON (.json) files.',
      errors: [`Received '${parsedSnapshot.format}' format; expected 'json'.`],
    };
  }

  const scrubbed = scrubObjectForWindowsSecrets(parsedSnapshot.structuredData);
  const data = scrubbed.value as Record<string, unknown>;
  const errors: string[] = [];

  // Reject unexpected top-level properties to harden untrusted input validation
  const unexpectedTopKeys = Object.keys(data).filter((k) => !ALLOWED_TOP_LEVEL_KEYS.has(k));
  if (unexpectedTopKeys.length > 0) {
    errors.push(
      `Unexpected top-level property(ies) in Windows bundle: ${unexpectedTopKeys.slice(0, 5).join(', ')}.`
    );
  }

  const schemaId = typeof data.schemaId === 'string' ? data.schemaId.trim() : '';
  const schemaVersion = typeof data.schemaVersion === 'string' ? data.schemaVersion.trim() : '';
  if (schemaId !== WINDOWS_BUNDLE_SCHEMA_ID) {
    errors.push(
      `Unsupported bundle schemaId '${schemaId || '(missing)'}'. Expected '${WINDOWS_BUNDLE_SCHEMA_ID}'.`
    );
  }
  if (!SUPPORTED_WINDOWS_BUNDLE_SCHEMA_VERSIONS.has(schemaVersion)) {
    errors.push(
      `Unsupported bundle schemaVersion '${schemaVersion || '(missing)'}'. Supported versions: ${Array.from(SUPPORTED_WINDOWS_BUNDLE_SCHEMA_VERSIONS).join(', ')}.`
    );
  }

  // Collector metadata validation
  const rawCollector =
    data.collector && typeof data.collector === 'object' && !Array.isArray(data.collector)
      ? (data.collector as Record<string, unknown>)
      : null;
  if (!rawCollector) {
    errors.push('Bundle must include a collector metadata object (name, version, readOnly).');
  } else {
    if (typeof rawCollector.name !== 'string' || !rawCollector.name.trim() || rawCollector.name.length > 128) {
      errors.push('collector.name must be a non-empty string (<= 128 chars).');
    }
    if (
      typeof rawCollector.version !== 'string' ||
      !/^\d+\.\d+\.\d+$/.test(rawCollector.version.trim())
    ) {
      errors.push('collector.version must be a valid semantic version (e.g., 1.0.0).');
    }
    if (rawCollector.readOnly !== true) {
      errors.push('collector.readOnly must be explicitly true.');
    }
  }

  const collectedAtRaw =
    typeof data.collectedAt === 'string' && data.collectedAt.trim()
      ? data.collectedAt.trim()
      : '';
  const collectedDate = collectedAtRaw ? new Date(collectedAtRaw) : null;
  if (!collectedDate || Number.isNaN(collectedDate.getTime())) {
    errors.push('Bundle must include a valid ISO-8601 collectedAt timestamp.');
  }

  const now = options.now ?? new Date();
  if (collectedDate && collectedDate.getTime() - now.getTime() > 24 * 60 * 60 * 1000) {
    errors.push('Bundle collectedAt timestamp is implausibly far in the future (> 24 hours ahead).');
  }

  const rawHost =
    data.host && typeof data.host === 'object' && !Array.isArray(data.host)
      ? (data.host as Record<string, unknown>)
      : null;
  if (!rawHost) {
    errors.push('Bundle must include a host metadata object.');
  } else {
    const unexpectedHostKeys = Object.keys(rawHost).filter((k) => !ALLOWED_HOST_KEYS.has(k));
    if (unexpectedHostKeys.length > 0) {
      errors.push(
        `Unexpected host metadata property(ies): ${unexpectedHostKeys.slice(0, 5).join(', ')}.`
      );
    }
    if (
      typeof rawHost.hostnameIdentifier !== 'string' ||
      !rawHost.hostnameIdentifier.trim() ||
      rawHost.hostnameIdentifier.length > 128
    ) {
      errors.push('host.hostnameIdentifier must be a non-empty string (<= 128 chars).');
    }
    if (
      typeof rawHost.buildNumber !== 'number' ||
      !Number.isInteger(rawHost.buildNumber) ||
      rawHost.buildNumber < 0 ||
      rawHost.buildNumber > 999999
    ) {
      errors.push('host.buildNumber must be a valid non-negative integer.');
    }
    // Contradictory host identity check: DomainController with partOfDomain === false
    if (rawHost.productType === 'DomainController' && rawHost.partOfDomain === false) {
      errors.push(
        'Contradictory host metadata: productType is DomainController while partOfDomain is false.'
      );
    }
  }

  const rawModules =
    data.modules && typeof data.modules === 'object' && !Array.isArray(data.modules)
      ? (data.modules as Record<string, unknown>)
      : null;
  if (!rawModules) {
    errors.push('Bundle must include a modules evidence object.');
  } else {
    const unexpectedModuleKeys = Object.keys(rawModules).filter(
      (k) => !ALLOWED_MODULE_SECTION_KEYS.has(k)
    );
    if (unexpectedModuleKeys.length > 0) {
      errors.push(
        `Unexpected module section(s) in Windows bundle: ${unexpectedModuleKeys.slice(0, 5).join(', ')}.`
      );
    }
  }

  if (errors.length > 0 || !rawHost || !rawModules || !rawCollector || !collectedDate) {
    return {
      ok: false,
      code: 'INVALID_WINDOWS_BUNDLE_SCHEMA',
      message: errors[0] ?? 'Windows offline evidence bundle failed schema validation.',
      errors,
    };
  }

  const rawProductType = String(rawHost.productType ?? 'Unknown').trim();
  const productType: WindowsHostIdentity['productType'] =
    rawProductType === 'Workstation' ||
    rawProductType === 'Server' ||
    rawProductType === 'DomainController'
      ? rawProductType
      : 'Unknown';

  const host: WindowsHostIdentity = {
    hostnameIdentifier: String(rawHost.hostnameIdentifier).trim().slice(0, 128),
    caption:
      typeof rawHost.caption === 'string' && rawHost.caption.trim()
        ? rawHost.caption.trim().slice(0, 160)
        : 'Unknown Windows',
    editionId:
      typeof rawHost.editionId === 'string' && rawHost.editionId.trim()
        ? rawHost.editionId.trim().slice(0, 64)
        : 'Unknown',
    productType,
    displayVersion:
      typeof rawHost.displayVersion === 'string' ? rawHost.displayVersion.trim().slice(0, 32) : '',
    releaseId: typeof rawHost.releaseId === 'string' ? rawHost.releaseId.trim().slice(0, 32) : '',
    version: typeof rawHost.version === 'string' ? rawHost.version.trim().slice(0, 64) : '',
    buildNumber: Number(rawHost.buildNumber),
    ubr:
      typeof rawHost.ubr === 'number' && Number.isInteger(rawHost.ubr) && rawHost.ubr >= 0
        ? rawHost.ubr
        : null,
    architecture:
      typeof rawHost.architecture === 'string' && rawHost.architecture.trim()
        ? rawHost.architecture.trim().slice(0, 32)
        : 'unknown',
    domainRole:
      typeof rawHost.domainRole === 'string' && rawHost.domainRole.trim()
        ? rawHost.domainRole.trim().slice(0, 48)
        : 'Unknown',
    partOfDomain: Boolean(rawHost.partOfDomain),
    isElevatedAdmin: Boolean(rawHost.isElevatedAdmin),
  };

  const versionSupport = evaluateWindowsVersionSupport(host);
  const ageHours = Math.max(0, (now.getTime() - collectedDate.getTime()) / (1000 * 60 * 60));
  const maxAge = options.maxBundleAgeHours ?? DEFAULT_MAX_WINDOWS_BUNDLE_AGE_HOURS;
  const stale = ageHours > maxAge;

  const bundleCollectionErrors: WindowsBundleCollectionErrorRecord[] = Array.isArray(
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

  const platformMetadata: DetectedPlatformMetadata = {
    distribution: versionSupport.displayName,
    distributionId: versionSupport.releaseId,
    distributionVersion: host.displayVersion || String(host.buildNumber),
    kernelVersion: `Build ${versionSupport.buildString}`,
    architecture: host.architecture,
    hostIdentifier: host.hostnameIdentifier,
    supportedDistribution: versionSupport.supported,
    supportNote: versionSupport.supportNote,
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
      host,
      versionSupport,
      platformMetadata,
      bundleCollectionErrors,
      modules: rawModules,
      secretLeakDetected: scrubbed.leaked,
    },
  };
}

export function summarizeWindowsOfflineBundleValidation(
  snapshot: OfflineSnapshotInput | undefined
): WindowsBundleValidationSummary {
  const res = parseAndValidateWindowsOfflineBundle(snapshot);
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
    code: 'WINDOWS_BUNDLE_VALIDATED',
    message: `Validated ${b.schemaId}@${b.schemaVersion} for ${b.platformMetadata.distribution} (${b.host.hostnameIdentifier}).`,
    errors: [],
    schemaId: b.schemaId,
    schemaVersion: b.schemaVersion,
    sanitizedFilename: b.parsedSnapshot.sanitizedFilename,
    byteLength: b.parsedSnapshot.byteLength,
    sha256: b.parsedSnapshot.sha256,
    collectedAt: b.collectedAt,
    stale: b.stale,
    platformMetadata: b.platformMetadata,
    availableSections,
    collectionErrorCount: b.bundleCollectionErrors.length,
    secretLeakRedacted: b.secretLeakDetected,
  };
}

export function buildWindowsSectionEvidence(params: {
  readonly context: AssessmentModuleExecutionContext;
  readonly bundle: ValidatedWindowsBundleEnvelope;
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
    .filter((e) => e.section === params.sectionName || e.section === 'host')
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
        'Potential secret material (BitLocker recovery password, NTLM hash, private key, or inline URL credential) was detected in the imported Windows bundle and automatically redacted before evaluation.',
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
      host: params.bundle.host,
      versionSupport: params.bundle.versionSupport,
      platformMetadata: params.bundle.platformMetadata,
      section: params.sectionData,
      bundleErrors: params.bundle.bundleCollectionErrors.filter(
        (e) => e.section === params.sectionName || e.section === 'host'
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
