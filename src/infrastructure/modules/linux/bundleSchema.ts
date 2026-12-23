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

export const LINUX_BUNDLE_SCHEMA_ID = 'sovaeye.linux.offline_bundle';
export const LINUX_BUNDLE_SCHEMA_VERSION = '1.1.0';
export const SUPPORTED_LINUX_BUNDLE_SCHEMA_VERSIONS: ReadonlySet<string> = new Set([
  '1.0.0',
  '1.1.0',
]);
export const DEFAULT_MAX_BUNDLE_AGE_HOURS = 168; // 7 days

export type LinuxDistroFamily = 'debian_family' | 'rhel_family' | 'suse_family' | 'unsupported';

export interface SupportedLinuxDistroSpec {
  readonly id: string;
  readonly displayName: string;
  readonly family: Exclude<LinuxDistroFamily, 'unsupported'>;
  readonly supportedMajorVersions: readonly string[];
}

/**
 * Explicitly tested and supported Linux distributions and versions for Stage 8C.1.
 */
export const SUPPORTED_LINUX_DISTRIBUTIONS: readonly SupportedLinuxDistroSpec[] = [
  {
    id: 'ubuntu',
    displayName: 'Ubuntu LTS',
    family: 'debian_family',
    supportedMajorVersions: ['20.04', '22.04', '24.04'],
  },
  {
    id: 'debian',
    displayName: 'Debian',
    family: 'debian_family',
    supportedMajorVersions: ['11', '12'],
  },
  {
    id: 'rhel',
    displayName: 'Red Hat Enterprise Linux',
    family: 'rhel_family',
    supportedMajorVersions: ['8', '9'],
  },
  {
    id: 'rocky',
    displayName: 'Rocky Linux',
    family: 'rhel_family',
    supportedMajorVersions: ['8', '9'],
  },
  {
    id: 'almalinux',
    displayName: 'AlmaLinux',
    family: 'rhel_family',
    supportedMajorVersions: ['8', '9'],
  },
  {
    id: 'sles',
    displayName: 'SUSE Linux Enterprise Server',
    family: 'suse_family',
    supportedMajorVersions: ['15'],
  },
];

export interface LinuxCollectedFileRecord {
  readonly path: string;
  readonly exists: boolean;
  readonly isSymlink: boolean;
  readonly readable: boolean;
  readonly ownerUid: number | null;
  readonly ownerGid: number | null;
  readonly mode: string | null;
  readonly truncated: boolean;
  readonly content: string | null;
}

export interface LinuxStatMetadataRecord {
  readonly path: string;
  readonly exists: boolean;
  readonly isSymlink: boolean;
  readonly isDirectory: boolean;
  readonly isRegularFile: boolean;
  readonly ownerUid: number | null;
  readonly ownerGid: number | null;
  readonly ownerName: string | null;
  readonly groupName: string | null;
  readonly mode: string | null;
}

export interface LinuxBundleCollectionErrorRecord {
  readonly section: string;
  readonly item: string;
  readonly code: string;
  readonly message: string;
}

export interface LinuxHostIdentity {
  readonly hostnameIdentifier: string;
  readonly osRelease: {
    readonly id: string;
    readonly versionId: string;
    readonly prettyName: string;
    readonly idLike: string;
  };
  readonly kernelVersion: string;
  readonly architecture: string;
  readonly isRoot: boolean;
}

export interface LinuxDistributionSupportResult {
  readonly supported: boolean;
  readonly family: LinuxDistroFamily;
  readonly id: string;
  readonly versionId: string;
  readonly displayName: string;
  readonly kernelVersion: string;
  readonly architecture: string;
  readonly supportNote: string;
}

export interface ValidatedLinuxBundleEnvelope {
  readonly parsedSnapshot: ParsedOfflineSnapshot;
  readonly schemaId: string;
  readonly schemaVersion: string;
  readonly collectedAt: string;
  readonly stale: boolean;
  readonly ageHours: number;
  readonly host: LinuxHostIdentity;
  readonly distroSupport: LinuxDistributionSupportResult;
  readonly platformMetadata: DetectedPlatformMetadata;
  readonly bundleCollectionErrors: readonly LinuxBundleCollectionErrorRecord[];
  readonly modules: Record<string, unknown>;
  readonly secretLeakDetected: boolean;
}

export interface LinuxBundleValidationSummary {
  readonly valid: boolean;
  readonly code: string;
  readonly message: string;
  readonly errors: readonly string[];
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

// Patterns that must NEVER be retained from untrusted Linux bundles
const SECRET_LEAK_PATTERNS: readonly RegExp[] = [
  /\$[156y]\$[A-Za-z0-9./$+=_-]{16,}/g, // Linux shadow crypt hashes ($6$, $y$, $5$, $1$)
  /\$2[abxy]\$\d{2}\$[A-Za-z0-9./]{40,}/g, // bcrypt hashes
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g, // Unterminated / truncated PEM key header
  /\b(?:https?|ftp|sftp):\/\/[^/\s:@]+:[^/\s@]+@/gi, // Inline repository/syslog URL credentials
];

export function scrubLinuxSensitiveContent(text: string): { scrubbed: string; leaked: boolean } {
  let leaked = false;
  let result = text;
  for (const pattern of SECRET_LEAK_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(result)) {
      leaked = true;
      pattern.lastIndex = 0;
      result = result.replace(pattern, '[REDACTED_SENSITIVE_MATERIAL]');
    }
  }
  return { scrubbed: result, leaked };
}

export function scrubObjectForLinuxSecrets(value: unknown, depth = 0): { value: unknown; leaked: boolean } {
  if (depth > 16 || value === null || value === undefined) {
    return { value, leaked: false };
  }
  if (typeof value === 'string') {
    const res = scrubLinuxSensitiveContent(value);
    return { value: res.scrubbed, leaked: res.leaked };
  }
  if (Array.isArray(value)) {
    let leaked = false;
    const out = value.map((item) => {
      const r = scrubObjectForLinuxSecrets(item, depth + 1);
      if (r.leaked) leaked = true;
      return r.value;
    });
    return { value: out, leaked };
  }
  if (typeof value === 'object') {
    let leaked = false;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const r = scrubObjectForLinuxSecrets(v, depth + 1);
      if (r.leaked) leaked = true;
      out[k] = r.value;
    }
    return { value: out, leaked };
  }
  return { value, leaked: false };
}

export function evaluateLinuxDistributionSupport(host: LinuxHostIdentity): LinuxDistributionSupportResult {
  const id = host.osRelease.id.trim().toLowerCase();
  const versionId = host.osRelease.versionId.trim();
  const major = versionId.split('.')[0] ?? '';
  const displayName =
    host.osRelease.prettyName.trim() ||
    (id ? `${id}${versionId ? ` ${versionId}` : ''}` : 'Unknown Linux Distribution');

  if (!id || !versionId) {
    return {
      supported: false,
      family: 'unsupported',
      id: id || 'unknown',
      versionId: versionId || 'unknown',
      displayName,
      kernelVersion: host.kernelVersion,
      architecture: host.architecture,
      supportNote:
        'Linux distribution ID or VERSION_ID is missing from /etc/os-release; distribution-specific controls cannot be reliably applied.',
    };
  }

  const spec = SUPPORTED_LINUX_DISTRIBUTIONS.find((d) => d.id === id);
  if (!spec) {
    return {
      supported: false,
      family: 'unsupported',
      id,
      versionId,
      displayName,
      kernelVersion: host.kernelVersion,
      architecture: host.architecture,
      supportNote: `Distribution '${displayName}' (${id} ${versionId}) is outside the explicitly supported Linux matrix (Ubuntu 20.04/22.04/24.04, Debian 11/12, RHEL/Rocky/AlmaLinux 8/9, SLES 15).`,
    };
  }

  const versionMatched =
    spec.id === 'ubuntu'
      ? spec.supportedMajorVersions.includes(versionId)
      : spec.supportedMajorVersions.includes(major) || spec.supportedMajorVersions.includes(versionId);

  if (!versionMatched) {
    return {
      supported: false,
      family: 'unsupported',
      id,
      versionId,
      displayName,
      kernelVersion: host.kernelVersion,
      architecture: host.architecture,
      supportNote: `${spec.displayName} version '${versionId}' is outside the supported release matrix (${spec.supportedMajorVersions.join(', ')}).`,
    };
  }

  return {
    supported: true,
    family: spec.family,
    id,
    versionId,
    displayName,
    kernelVersion: host.kernelVersion,
    architecture: host.architecture,
    supportNote: `Supported ${spec.displayName} ${versionId} (${spec.family.replace('_', ' ')}).`,
  };
}

export function parseKernelMajorMinor(kernelVersion: string): { major: number; minor: number } | null {
  const m = /^(\d+)\.(\d+)/.exec(kernelVersion.trim());
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]) };
}

export function parseLinuxFileRecord(raw: unknown): LinuxCollectedFileRecord | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const rec = raw as Record<string, unknown>;
  const path = typeof rec.path === 'string' ? rec.path.trim() : '';
  if (!path) return null;
  return {
    path,
    exists: Boolean(rec.exists),
    isSymlink: Boolean(rec.isSymlink),
    readable: Boolean(rec.readable),
    ownerUid: typeof rec.ownerUid === 'number' && Number.isFinite(rec.ownerUid) ? rec.ownerUid : null,
    ownerGid: typeof rec.ownerGid === 'number' && Number.isFinite(rec.ownerGid) ? rec.ownerGid : null,
    mode: typeof rec.mode === 'string' ? rec.mode.trim() : null,
    truncated: Boolean(rec.truncated),
    content: typeof rec.content === 'string' ? rec.content : null,
  };
}

export function parseLinuxStatRecord(raw: unknown): LinuxStatMetadataRecord | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const rec = raw as Record<string, unknown>;
  const path = typeof rec.path === 'string' ? rec.path.trim() : '';
  if (!path) return null;
  return {
    path,
    exists: Boolean(rec.exists),
    isSymlink: Boolean(rec.isSymlink),
    isDirectory: Boolean(rec.isDirectory),
    isRegularFile: Boolean(rec.isRegularFile),
    ownerUid: typeof rec.ownerUid === 'number' && Number.isFinite(rec.ownerUid) ? rec.ownerUid : null,
    ownerGid: typeof rec.ownerGid === 'number' && Number.isFinite(rec.ownerGid) ? rec.ownerGid : null,
    ownerName: typeof rec.ownerName === 'string' && rec.ownerName.trim() ? rec.ownerName.trim() : null,
    groupName: typeof rec.groupName === 'string' && rec.groupName.trim() ? rec.groupName.trim() : null,
    mode: typeof rec.mode === 'string' && rec.mode.trim() ? rec.mode.trim() : null,
  };
}

/**
 * Validates an untrusted offline Linux evidence bundle via Stage 8A's hardened
 * `validateAndParseOfflineSnapshot()` transport and verifies the v1.0.0 envelope.
 */
export function parseAndValidateLinuxOfflineBundle(
  snapshot: OfflineSnapshotInput | undefined,
  options: { readonly maxBundleAgeHours?: number; readonly now?: Date } = {}
):
  | { readonly ok: true; readonly bundle: ValidatedLinuxBundleEnvelope }
  | { readonly ok: false; readonly code: string; readonly message: string; readonly errors: readonly string[] } {
  if (!snapshot) {
    return {
      ok: false,
      code: 'OFFLINE_BUNDLE_REQUIRED',
      message: 'An offline Linux evidence bundle JSON payload is required for assessment.',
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
        : 'Offline evidence bundle failed safety validation.';
    return { ok: false, code, message, errors: [message] };
  }

  if (parsedSnapshot.format !== 'json') {
    return {
      ok: false,
      code: 'INVALID_BUNDLE_FORMAT',
      message: 'Linux offline evidence bundles must be UTF-8 JSON (.json) files.',
      errors: [`Received '${parsedSnapshot.format}' format; expected 'json'.`],
    };
  }

  const scrubbed = scrubObjectForLinuxSecrets(parsedSnapshot.structuredData);
  const data = scrubbed.value as Record<string, unknown>;
  const errors: string[] = [];

  const schemaId = typeof data.schemaId === 'string' ? data.schemaId.trim() : '';
  const schemaVersion = typeof data.schemaVersion === 'string' ? data.schemaVersion.trim() : '';
  if (schemaId !== LINUX_BUNDLE_SCHEMA_ID) {
    errors.push(
      `Unsupported bundle schemaId '${schemaId || '(missing)'}'. Expected '${LINUX_BUNDLE_SCHEMA_ID}'.`
    );
  }
  if (!SUPPORTED_LINUX_BUNDLE_SCHEMA_VERSIONS.has(schemaVersion)) {
    errors.push(
      `Unsupported bundle schemaVersion '${schemaVersion || '(missing)'}'. Supported versions: ${Array.from(SUPPORTED_LINUX_BUNDLE_SCHEMA_VERSIONS).join(', ')}.`
    );
  }

  const collectedAtRaw =
    typeof data.collectedAt === 'string' && data.collectedAt.trim()
      ? data.collectedAt.trim()
      : '';
  const collectedDate = collectedAtRaw ? new Date(collectedAtRaw) : null;
  if (!collectedDate || Number.isNaN(collectedDate.getTime())) {
    errors.push('Bundle must include a valid ISO-8601 collectedAt timestamp.');
  }

  const rawHost =
    data.host && typeof data.host === 'object' && !Array.isArray(data.host)
      ? (data.host as Record<string, unknown>)
      : null;
  if (!rawHost) {
    errors.push('Bundle must include a host metadata object.');
  }

  const rawModules =
    data.modules && typeof data.modules === 'object' && !Array.isArray(data.modules)
      ? (data.modules as Record<string, unknown>)
      : null;
  if (!rawModules) {
    errors.push('Bundle must include a modules evidence object.');
  }

  if (errors.length > 0 || !rawHost || !rawModules || !collectedDate) {
    return {
      ok: false,
      code: 'INVALID_LINUX_BUNDLE_SCHEMA',
      message: errors[0] ?? 'Linux offline evidence bundle failed schema validation.',
      errors,
    };
  }

  const rawOs =
    rawHost.osRelease && typeof rawHost.osRelease === 'object' && !Array.isArray(rawHost.osRelease)
      ? (rawHost.osRelease as Record<string, unknown>)
      : {};

  const host: LinuxHostIdentity = {
    hostnameIdentifier:
      typeof rawHost.hostnameIdentifier === 'string' && rawHost.hostnameIdentifier.trim()
        ? rawHost.hostnameIdentifier.trim().slice(0, 128)
        : 'unknown-host',
    osRelease: {
      id: typeof rawOs.id === 'string' ? rawOs.id.trim().toLowerCase() : '',
      versionId: typeof rawOs.versionId === 'string' ? rawOs.versionId.trim() : '',
      prettyName: typeof rawOs.prettyName === 'string' ? rawOs.prettyName.trim() : '',
      idLike: typeof rawOs.idLike === 'string' ? rawOs.idLike.trim().toLowerCase() : '',
    },
    kernelVersion:
      typeof rawHost.kernelVersion === 'string' && rawHost.kernelVersion.trim()
        ? rawHost.kernelVersion.trim()
        : 'unknown',
    architecture:
      typeof rawHost.architecture === 'string' && rawHost.architecture.trim()
        ? rawHost.architecture.trim()
        : 'unknown',
    isRoot: Boolean(rawHost.isRoot),
  };

  const distroSupport = evaluateLinuxDistributionSupport(host);
  const now = options.now ?? new Date();
  const ageHours = Math.max(0, (now.getTime() - collectedDate.getTime()) / (1000 * 60 * 60));
  const maxAge = options.maxBundleAgeHours ?? DEFAULT_MAX_BUNDLE_AGE_HOURS;
  const stale = ageHours > maxAge;

  const bundleCollectionErrors: LinuxBundleCollectionErrorRecord[] = Array.isArray(
    data.collectionErrors
  )
    ? data.collectionErrors
        .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object'))
        .map((e) => ({
          section: String(e.section ?? 'general').trim(),
          item: String(e.item ?? 'unknown').trim(),
          code: String(e.code ?? 'COLLECTION_ERROR').trim(),
          message: String(e.message ?? 'Collection error recorded by collector.').trim(),
        }))
    : [];

  const platformMetadata: DetectedPlatformMetadata = {
    distribution: distroSupport.displayName,
    distributionId: distroSupport.id,
    distributionVersion: distroSupport.versionId,
    kernelVersion: host.kernelVersion,
    architecture: host.architecture,
    hostIdentifier: host.hostnameIdentifier,
    supportedDistribution: distroSupport.supported,
    supportNote: distroSupport.supportNote,
  };

  return {
    ok: true,
    bundle: {
      parsedSnapshot,
      schemaId,
      schemaVersion,
      collectedAt: collectedDate.toISOString(),
      stale,
      ageHours: Math.round(ageHours * 10) / 10,
      host,
      distroSupport,
      platformMetadata,
      bundleCollectionErrors,
      modules: rawModules,
      secretLeakDetected: scrubbed.leaked,
    },
  };
}

export function summarizeLinuxOfflineBundleValidation(
  snapshot: OfflineSnapshotInput | undefined
): LinuxBundleValidationSummary {
  const res = parseAndValidateLinuxOfflineBundle(snapshot);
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
    code: 'LINUX_BUNDLE_VALIDATED',
    message: `Validated ${b.schemaId}@${b.schemaVersion} for ${b.platformMetadata.distribution} (${b.host.hostnameIdentifier}).`,
    errors: [],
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

export function buildLinuxSectionEvidence(params: {
  readonly context: AssessmentModuleExecutionContext;
  readonly bundle: ValidatedLinuxBundleEnvelope;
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
        'Potential password hash or private key material was detected in the imported bundle and automatically redacted before evaluation.',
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
      stale: params.bundle.stale,
      ageHours: params.bundle.ageHours,
      host: params.bundle.host,
      distroSupport: params.bundle.distroSupport,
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
