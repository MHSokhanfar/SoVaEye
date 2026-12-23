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

export const IDP_BUNDLE_SCHEMA_ID = 'sovaeye.idp.sso_mfa';
export const IDP_BUNDLE_SCHEMA_VERSION = '1.0.0';
export const SUPPORTED_IDP_BUNDLE_SCHEMA_VERSIONS: ReadonlySet<string> = new Set(['1.0.0']);
export const DEFAULT_MAX_IDP_BUNDLE_AGE_HOURS = 168; // 7 days

export const SUPPORTED_IDP_PROVIDERS: ReadonlySet<string> = new Set([
  'microsoft_entra_id',
  'okta',
  'keycloak',
]);

const ALLOWED_IDP_TOP_KEYS = new Set([
  'schemaId',
  'schemaVersion',
  'collector',
  'collectedAt',
  'provider',
  'providerDisplayName',
  'providerVersion',
  'tenantId',
  'tenantDomain',
  'scope',
  'collectionErrors',
  'ssoMetadata',
  'mfaRegistrationSummary',
  'conditionalAccessPolicies',
  'authenticationMethodsPolicy',
  'breakGlassAccounts',
]);

const ALLOWED_IDP_SCOPE_KEYS = new Set([
  'coverageLevel',
  'collectionScopeType',
  'tenantScoped',
  'forestWideClaimSupported',
  'tenantWideComplete',
  'unsupportedAreas',
  'truncatedSections',
  'limitsApplied',
]);

export interface IdpCollectionErrorRecord {
  readonly section: string;
  readonly item: string;
  readonly code: string;
  readonly message: string;
}

export interface IdpScopeMetadata {
  readonly coverageLevel: 'tenant_scoped' | 'partial_tenant';
  readonly collectionScopeType: 'tenant_scoped' | 'partial_tenant';
  readonly tenantScoped: boolean;
  readonly tenantWideComplete: boolean;
  readonly unsupportedAreas: readonly string[];
  readonly truncatedSections: readonly string[];
}

export interface ValidatedIdpOfflineEnvelope {
  readonly parsedSnapshot: ParsedOfflineSnapshot;
  readonly schemaId: string;
  readonly schemaVersion: string;
  readonly collectorName: string;
  readonly collectorVersion: string;
  readonly collectedAt: string;
  readonly stale: boolean;
  readonly ageHours: number;
  readonly provider: string;
  readonly providerDisplayName: string;
  readonly providerVersion: string;
  readonly providerSupported: boolean;
  readonly tenantId: string;
  readonly tenantDomain: string;
  readonly scope: IdpScopeMetadata;
  readonly platformMetadata: DetectedPlatformMetadata;
  readonly collectionErrors: readonly IdpCollectionErrorRecord[];
  readonly payload: Record<string, unknown>;
  readonly secretLeakDetected: boolean;
}

export interface IdpBundleValidationSummary {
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
  readonly provider?: string;
  readonly providerSupported?: boolean;
  readonly platformMetadata?: DetectedPlatformMetadata;
  readonly scope?: IdpScopeMetadata;
  readonly availableSections?: readonly string[];
  readonly collectionErrorCount?: number;
  readonly secretLeakRedacted?: boolean;
}

const IDP_SECRET_LEAK_PATTERNS: readonly RegExp[] = [
  /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, // JWT / OAuth access or ID token
  /\bBearer\s+[A-Za-z0-9\-._~+/=]{12,}/gi,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b(?:https?|ldaps?|ftp|sftp):\/\/[^/\s:@]+:[^/\s@]+@/gi,
  /\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b/g,
];

const IDP_FORBIDDEN_SECRET_KEYS =
  /^(accessToken|refreshToken|idToken|clientSecret|client_secret|oauthSecret|signingKey|privateKey|certificatePrivateKey|privateKeyPem|pfxData|pfxPassword|samlSigningPrivateKey|oidcClientSecret|sessionCookie|authorizationCode|password|apiKey|secretValue|tokenValue)$/i;

export function scrubIdpSensitiveContent(text: string): { scrubbed: string; leaked: boolean } {
  let leaked = false;
  let result = text;
  for (const pat of IDP_SECRET_LEAK_PATTERNS) {
    pat.lastIndex = 0;
    if (pat.test(result)) {
      leaked = true;
      pat.lastIndex = 0;
      result = result.replace(pat, '[REDACTED_IDP_SECRET]');
    }
  }
  return { scrubbed: result, leaked };
}

export function scrubObjectForIdpSecrets(
  value: unknown,
  depth = 0
): { value: unknown; leaked: boolean } {
  if (depth > 16 || value === null || value === undefined) {
    return { value, leaked: false };
  }
  if (typeof value === 'string') {
    const res = scrubIdpSensitiveContent(value);
    return { value: res.scrubbed, leaked: res.leaked };
  }
  if (Array.isArray(value)) {
    let leaked = false;
    const out = value.map((item) => {
      const r = scrubObjectForIdpSecrets(item, depth + 1);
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
      if (IDP_FORBIDDEN_SECRET_KEYS.test(k)) {
        leaked = true;
        out[k] = '[REDACTED_IDP_SECRET]';
        continue;
      }
      const r = scrubObjectForIdpSecrets(v, depth + 1);
      if (r.leaked) leaked = true;
      out[k] = r.value;
    }
    return { value: out, leaked };
  }
  return { value, leaked: false };
}

export type IdpBundleParseResult =
  | { readonly ok: true; readonly bundle: ValidatedIdpOfflineEnvelope }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
      readonly errors: readonly string[];
    };

export function parseAndValidateIdpOfflineBundle(
  snapshot: OfflineSnapshotInput | undefined,
  options: { readonly now?: Date; readonly maxBundleAgeHours?: number } = {}
): IdpBundleParseResult {
  if (!snapshot || typeof snapshot.rawContent !== 'string' || !snapshot.rawContent.trim()) {
    return {
      ok: false,
      code: 'MISSING_OFFLINE_BUNDLE',
      message: 'An Identity Provider offline configuration export JSON payload is required.',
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
      message: 'Failed to validate IdP offline snapshot payload.',
      errors: ['Malformed or unreadable offline snapshot payload.'],
    };
  }

  if (parsedSnapshot.format !== 'json') {
    return {
      ok: false,
      code: 'UNSUPPORTED_IDP_BUNDLE_FORMAT',
      message: `IdP offline assessment requires JSON format (received '${parsedSnapshot.format}').`,
      errors: ['Provide a JSON configuration export matching schemaId sovaeye.idp.sso_mfa.'],
    };
  }

  const rawData = parsedSnapshot.structuredData;
  if (!rawData || typeof rawData !== 'object' || Array.isArray(rawData)) {
    return {
      ok: false,
      code: 'INVALID_IDP_BUNDLE_STRUCTURE',
      message: 'IdP offline bundle root must be a JSON object.',
      errors: ['Bundle root is not a JSON object.'],
    };
  }

  const scrubbed = scrubObjectForIdpSecrets(rawData);
  const data = scrubbed.value as Record<string, unknown>;
  const errors: string[] = [];

  const schemaId = typeof data.schemaId === 'string' ? data.schemaId.trim() : '';
  if (schemaId && schemaId !== IDP_BUNDLE_SCHEMA_ID) {
    return {
      ok: false,
      code: 'CROSS_PLATFORM_BUNDLE_REJECTED',
      message: `Bundle schemaId '${schemaId}' is not an Identity Provider export. Expected '${IDP_BUNDLE_SCHEMA_ID}'.`,
      errors: [`Unsupported bundle schemaId '${schemaId}'. Expected '${IDP_BUNDLE_SCHEMA_ID}'.`],
    };
  }

  const unknownTop = Object.keys(data).filter((k) => !ALLOWED_IDP_TOP_KEYS.has(k));
  if (unknownTop.length > 0) {
    errors.push(`Unexpected top-level property(ies) in IdP bundle: ${unknownTop.join(', ')}.`);
  }

  if (schemaId !== IDP_BUNDLE_SCHEMA_ID) {
    errors.push(`Unsupported bundle schemaId '${schemaId || '(missing)'}'. Expected '${IDP_BUNDLE_SCHEMA_ID}'.`);
  }

  const schemaVersion = typeof data.schemaVersion === 'string' ? data.schemaVersion.trim() : '';
  if (!SUPPORTED_IDP_BUNDLE_SCHEMA_VERSIONS.has(schemaVersion)) {
    errors.push(
      `Unsupported IdP bundle schemaVersion '${schemaVersion || '(missing)'}'. Supported version(s): ${Array.from(SUPPORTED_IDP_BUNDLE_SCHEMA_VERSIONS).join(', ')}.`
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

  const provider =
    typeof data.provider === 'string' ? data.provider.trim().toLowerCase().slice(0, 64) : '';
  if (!provider) {
    errors.push('provider must be explicitly declared (e.g., microsoft_entra_id, okta, keycloak).');
  }

  const tenantDomain =
    typeof data.tenantDomain === 'string' ? data.tenantDomain.trim().slice(0, 128) : '';
  if (!tenantDomain) {
    errors.push('tenantDomain must be a non-empty string.');
  }

  const rawScope = data.scope as Record<string, unknown> | undefined;
  if (!rawScope || typeof rawScope !== 'object' || Array.isArray(rawScope)) {
    errors.push('scope metadata object is required to state tenant vs partial coverage.');
  } else {
    const badScopeKeys = Object.keys(rawScope).filter((k) => !ALLOWED_IDP_SCOPE_KEYS.has(k));
    if (badScopeKeys.length > 0) {
      errors.push(`Unexpected scope property(ies): ${badScopeKeys.join(', ')}.`);
    }
  }

  if (errors.length > 0 || !rawCollector || !rawScope) {
    return {
      ok: false,
      code: 'INVALID_IDP_BUNDLE_SCHEMA',
      message: errors.join(' '),
      errors,
    };
  }

  const providerSupported = SUPPORTED_IDP_PROVIDERS.has(provider);
  const providerDisplayName =
    typeof data.providerDisplayName === 'string' && data.providerDisplayName.trim()
      ? data.providerDisplayName.trim().slice(0, 80)
      : provider === 'microsoft_entra_id'
        ? 'Microsoft Entra ID'
        : provider === 'okta'
          ? 'Okta Identity Cloud'
          : provider === 'keycloak'
            ? 'Keycloak'
            : provider;
  const providerVersion =
    typeof data.providerVersion === 'string' && data.providerVersion.trim()
      ? data.providerVersion.trim().slice(0, 64)
      : 'unspecified';
  const tenantId =
    typeof data.tenantId === 'string' && data.tenantId.trim()
      ? data.tenantId.trim().slice(0, 128)
      : 'unspecified';

  const rawCov = String(rawScope.coverageLevel ?? rawScope.collectionScopeType ?? 'tenant_scoped').trim();
  const coverageLevel: IdpScopeMetadata['coverageLevel'] =
    rawCov === 'partial_tenant' ? 'partial_tenant' : 'tenant_scoped';

  const scope: IdpScopeMetadata = {
    coverageLevel,
    collectionScopeType: coverageLevel,
    tenantScoped: rawScope.tenantScoped !== false,
    tenantWideComplete:
      coverageLevel === 'tenant_scoped' && rawScope.tenantWideComplete === true,
    unsupportedAreas: Array.isArray(rawScope.unsupportedAreas)
      ? rawScope.unsupportedAreas.filter((s): s is string => typeof s === 'string').slice(0, 30)
      : [],
    truncatedSections: Array.isArray(rawScope.truncatedSections)
      ? rawScope.truncatedSections.filter((s): s is string => typeof s === 'string').slice(0, 20)
      : [],
  };

  const ageHours = Math.max(0, (now.getTime() - collectedDate.getTime()) / (1000 * 60 * 60));
  const stale = ageHours > (options.maxBundleAgeHours ?? DEFAULT_MAX_IDP_BUNDLE_AGE_HOURS);

  const collectionErrors: IdpCollectionErrorRecord[] = Array.isArray(data.collectionErrors)
    ? data.collectionErrors
        .slice(0, 100)
        .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object'))
        .map((e) => ({
          section: String(e.section ?? 'general').trim().slice(0, 64),
          item: String(e.item ?? 'unknown').trim().slice(0, 128),
          code: String(e.code ?? 'COLLECTION_ERROR').trim().slice(0, 64),
          message: String(e.message ?? 'Collection error recorded.').trim().slice(0, 300),
        }))
    : [];

  const platformMetadata: DetectedPlatformMetadata = {
    distribution: `${providerDisplayName} (${tenantDomain})`,
    distributionId: provider,
    distributionVersion: providerVersion,
    kernelVersion: `Tenant ${tenantId}`,
    architecture: coverageLevel,
    hostIdentifier: `${tenantDomain} (${providerDisplayName})`,
    supportedDistribution: providerSupported,
    supportNote: providerSupported
      ? `Explicit read-only ${providerDisplayName} tenant policy export (${scope.coverageLevel}).`
      : `Identity provider '${provider}' is not supported by SoVaEye's IdP evaluator; unverified controls emit insufficient_evidence.`,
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
      provider,
      providerDisplayName,
      providerVersion,
      providerSupported,
      tenantId,
      tenantDomain,
      scope,
      platformMetadata,
      collectionErrors,
      payload: data,
      secretLeakDetected: scrubbed.leaked,
    },
  };
}

export function summarizeIdpOfflineBundleValidation(
  snapshot: OfflineSnapshotInput | undefined
): IdpBundleValidationSummary {
  const res = parseAndValidateIdpOfflineBundle(snapshot);
  if (!res.ok) {
    return {
      valid: false,
      code: res.code,
      message: res.message,
      errors: res.errors,
    };
  }
  const b = res.bundle;
  const sectionKeys = [
    'ssoMetadata',
    'mfaRegistrationSummary',
    'conditionalAccessPolicies',
    'authenticationMethodsPolicy',
    'breakGlassAccounts',
  ].filter((k) => b.payload[k] !== undefined && b.payload[k] !== null);

  return {
    valid: true,
    code: 'IDP_BUNDLE_VALIDATED',
    message: `Validated ${b.schemaId}@${b.schemaVersion} for ${b.providerDisplayName} tenant ${b.tenantDomain} (${b.scope.coverageLevel}).`,
    errors: [],
    schemaId: b.schemaId,
    schemaVersion: b.schemaVersion,
    sanitizedFilename: b.parsedSnapshot.sanitizedFilename,
    byteLength: b.parsedSnapshot.byteLength,
    sha256: b.parsedSnapshot.sha256,
    collectedAt: b.collectedAt,
    stale: b.stale,
    provider: b.provider,
    providerSupported: b.providerSupported,
    platformMetadata: b.platformMetadata,
    scope: b.scope,
    availableSections: sectionKeys,
    collectionErrorCount: b.collectionErrors.length,
    secretLeakRedacted: b.secretLeakDetected,
  };
}

export function buildIdpSectionEvidence(params: {
  readonly context: AssessmentModuleExecutionContext;
  readonly bundle: ValidatedIdpOfflineEnvelope;
}): {
  readonly evidence: InfrastructureEvidence;
  readonly collectionErrors: AssessmentCollectionError[];
} {
  const knownSecrets = params.context.credentialSecret?.secretValue
    ? [params.context.credentialSecret.secretValue]
    : [];

  const relevantErrors: AssessmentCollectionError[] = params.bundle.collectionErrors.map((e) => ({
    code: e.code,
    stage: 'evidence_collection',
    message: `[${e.item}] ${e.message}`,
    evidenceId: 'idp_policy_snapshot',
    recoverable: true,
    timestamp: params.bundle.collectedAt,
  }));

  if (params.bundle.secretLeakDetected) {
    relevantErrors.push({
      code: 'SENSITIVE_MATERIAL_REDACTED',
      stage: 'evidence_validation',
      message:
        'Potential authentication artifact or secret material (OAuth/JWT token, client secret, private key, or credential) was detected in the imported IdP export and automatically redacted.',
      evidenceId: 'idp_policy_snapshot',
      recoverable: true,
      timestamp: new Date().toISOString(),
    });
  }

  const evidence = createInfrastructureEvidence({
    assetId: params.context.asset.id,
    adapterId: params.context.profile.adapterId || 'offline_evidence_bundle',
    collectionMethod: 'offline_snapshot',
    sourceType: 'offline_snapshot',
    evidenceType: 'idp_policy_snapshot',
    collectedAt: params.bundle.collectedAt,
    content: {
      schemaId: params.bundle.schemaId,
      schemaVersion: params.bundle.schemaVersion,
      collectorName: params.bundle.collectorName,
      collectorVersion: params.bundle.collectorVersion,
      stale: params.bundle.stale,
      ageHours: params.bundle.ageHours,
      provider: params.bundle.provider,
      providerDisplayName: params.bundle.providerDisplayName,
      providerVersion: params.bundle.providerVersion,
      providerSupported: params.bundle.providerSupported,
      tenantId: params.bundle.tenantId,
      tenantDomain: params.bundle.tenantDomain,
      scope: params.bundle.scope,
      platformMetadata: params.bundle.platformMetadata,
      section: {
        provider: params.bundle.provider,
        providerDisplayName: params.bundle.providerDisplayName,
        providerVersion: params.bundle.providerVersion,
        tenantId: params.bundle.tenantId,
        tenantDomain: params.bundle.tenantDomain,
        ssoMetadata: params.bundle.payload.ssoMetadata,
        mfaRegistrationSummary: params.bundle.payload.mfaRegistrationSummary,
        conditionalAccessPolicies: params.bundle.payload.conditionalAccessPolicies,
        authenticationMethodsPolicy: params.bundle.payload.authenticationMethodsPolicy,
        breakGlassAccounts: params.bundle.payload.breakGlassAccounts,
      },
      bundleErrors: params.bundle.collectionErrors,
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
