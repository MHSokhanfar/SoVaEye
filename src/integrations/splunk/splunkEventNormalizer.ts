import { redactSecretString } from '../../infrastructure/credentialManager.ts';
import {
  deriveStableFindingRuleId,
  extractSafeFindingDescription,
  extractVerifiedFindingMetadata,
  sanitizeBoundedFindingEvidence,
  sanitizeInfrastructureAssetId,
  sanitizeInfrastructurePlatformFamily,
  sanitizeInfrastructureTargetHost,
  sanitizeInfrastructureVendor,
  sanitizeNetworkPort,
} from '../../ops/eventProducerHelpers.ts';
import { redactSecretsInString } from '../../scanners/modules/specSafety.ts';
import type { NormalizedEventEnvelope } from '../delivery/types.ts';
import {
  SPLUNK_SEVERITY_RANK,
  getDefaultSourcetypeForEvent,
  isVerifiedSplunkEvent,
  normalizeSplunkSeverity,
} from './splunkEventCatalog.ts';
import {
  mapCanonicalEvent,
  resolveCimMappingProfile,
  type CimMappingProfileId,
} from './cim/index.ts';
import {
  SPLUNK_EVENT_SCHEMA_VERSION,
  SplunkIntegrationError,
  type SplunkEventType,
  type SplunkHecEnvelope,
  type SplunkNormalizedAsset,
  type SplunkNormalizedEvent,
} from './types.ts';

export const SPLUNK_MAX_PAYLOAD_BYTES = 65_536;
const MAX_NESTING_DEPTH = 10;
const MAX_NODE_COUNT = 400;
const MAX_STRING_LENGTH = 4_096;
const MAX_TITLE_LENGTH = 240;

const PROTOTYPE_POLLUTION_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

const SENSITIVE_FIELD_NAME_PATTERN =
  /(pass(word|phrase|code)?|secret|token|hec[_-]?token|splunk[_-]?token|api[_-]?key|apikey|auth(orization)?|credential|private[_-]?key|bearer|cookie|session[_-]?id|client[_-]?secret|signing[_-]?key|webhook[_-]?secret|access[_-]?key|refresh[_-]?token|x-api-key|set-cookie)/i;

const SAFE_INDEX_PATTERN = /^[a-z0-9][a-z0-9_-]{0,79}$/;
const SAFE_SOURCE_PATTERN = /^[a-zA-Z0-9._:/-]{1,128}$/;
const SAFE_HOST_PATTERN = /^[a-zA-Z0-9._-]{1,253}$/;

export interface SplunkNormalizationOptions {
  readonly integrationId?: string;
  readonly deliveryId?: string;
  readonly idempotencyKey?: string | null;
  readonly targetIndex?: string | null;
  readonly defaultSource?: string | null;
  readonly hostOverride?: string | null;
  readonly maxPayloadBytes?: number;
  readonly knownSecretsToScrub?: readonly string[];
  /**
   * Optional Splunk CIM mapping profile (Stage 8O-C Phase E2-1B).
   * Missing/empty resolves to `'canonical_only'`. Unknown values fail closed.
   */
  readonly cimMappingProfile?: CimMappingProfileId | string | null;
}

export interface SplunkNormalizedOutput {
  readonly event: SplunkNormalizedEvent;
  readonly hecEnvelope: SplunkHecEnvelope;
  readonly payloadJson: string;
  readonly payloadBytes: number;
}

interface SanitizeState {
  nodeCount: number;
  ancestors: WeakSet<object>;
  knownSecrets: readonly string[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function scrubString(
  raw: string,
  knownSecrets: readonly string[],
  maxLength = MAX_STRING_LENGTH
): string {
  const truncated =
    raw.length > maxLength ? `${raw.slice(0, maxLength)}...[truncated]` : raw;
  return redactSecretsInString(redactSecretString(truncated, knownSecrets));
}

function sanitizeUnknown(
  value: unknown,
  depth: number,
  state: SanitizeState
): unknown {
  if (depth > MAX_NESTING_DEPTH) {
    throw new SplunkIntegrationError(
      'SPLUNK_PAYLOAD_TOO_DEEP',
      400,
      `Splunk event payload exceeds maximum safe nesting depth (${MAX_NESTING_DEPTH}).`
    );
  }

  state.nodeCount += 1;
  if (state.nodeCount > MAX_NODE_COUNT) {
    throw new SplunkIntegrationError(
      'SPLUNK_PAYLOAD_TOO_COMPLEX',
      400,
      `Splunk event payload exceeds maximum safe node count (${MAX_NODE_COUNT}).`
    );
  }

  if (value === null) return null;

  const t = typeof value;
  if (t === 'boolean') return value;
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new SplunkIntegrationError(
        'SPLUNK_PAYLOAD_INVALID_NUMBER',
        400,
        'Splunk event payload must not contain NaN or Infinity.'
      );
    }
    return value;
  }
  if (t === 'string') {
    return scrubString(value as string, state.knownSecrets);
  }
  if (t === 'undefined') {
    return undefined;
  }
  if (t === 'function' || t === 'symbol' || t === 'bigint') {
    throw new SplunkIntegrationError(
      'SPLUNK_PAYLOAD_UNSUPPORTED_TYPE',
      400,
      `Splunk event payload contains unsupported value type "${t}".`
    );
  }

  if (Array.isArray(value)) {
    if (state.ancestors.has(value)) {
      throw new SplunkIntegrationError(
        'SPLUNK_PAYLOAD_CIRCULAR',
        400,
        'Splunk event payload must not contain circular references.'
      );
    }
    state.ancestors.add(value);
    try {
      const out: unknown[] = [];
      for (const item of value) {
        const sanitized = sanitizeUnknown(item, depth + 1, state);
        if (sanitized !== undefined) {
          out.push(sanitized);
        }
      }
      return out;
    } finally {
      state.ancestors.delete(value);
    }
  }

  if (!isPlainObject(value)) {
    throw new SplunkIntegrationError(
      'SPLUNK_PAYLOAD_INVALID_OBJECT',
      400,
      'Splunk event payload must contain plain JSON objects only.'
    );
  }

  if (state.ancestors.has(value)) {
    throw new SplunkIntegrationError(
      'SPLUNK_PAYLOAD_CIRCULAR',
      400,
      'Splunk event payload must not contain circular references.'
    );
  }

  state.ancestors.add(value);
  try {
    const out: Record<string, unknown> = Object.create(null);
    for (const key of Object.keys(value)) {
      if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
        throw new SplunkIntegrationError(
          'SPLUNK_PAYLOAD_PROTOTYPE_POLLUTION',
          400,
          `Prohibited prototype-pollution key "${key}" rejected in Splunk event payload.`
        );
      }
      if (SENSITIVE_FIELD_NAME_PATTERN.test(key)) {
        out[key] = '[REDACTED]';
        continue;
      }
      const sanitized = sanitizeUnknown(value[key], depth + 1, state);
      if (sanitized !== undefined) {
        out[key] = sanitized;
      }
    }
    return { ...out };
  } finally {
    state.ancestors.delete(value);
  }
}

function asNonEmptyString(
  value: unknown,
  knownSecrets: readonly string[],
  maxLength = MAX_STRING_LENGTH
): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  return scrubString(trimmed, knownSecrets, maxLength);
}

function sanitizeUrlForEvent(
  rawUrl: unknown,
  knownSecrets: readonly string[]
): { url?: string; host?: string } {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return {};
  const trimmed = rawUrl.trim();
  try {
    const parsed = new URL(trimmed);
    parsed.username = '';
    parsed.password = '';
    parsed.hash = '';
    const host = parsed.hostname.toLowerCase();
    const cleanUrl = scrubString(parsed.toString(), knownSecrets, 1024);
    return { url: cleanUrl, host: host || undefined };
  } catch {
    return { url: scrubString(trimmed, knownSecrets, 1024) };
  }
}

/**
 * Normalizes an input timestamp into both a canonical UTC ISO-8601 string and a
 * Splunk HEC numeric Unix epoch timestamp in seconds (millisecond precision).
 */
export function normalizeEventTimestamp(rawTimestamp?: string | null): {
  isoUtc: string;
  epochSeconds: number;
} {
  let ms = Date.now();
  if (typeof rawTimestamp === 'string' && rawTimestamp.trim()) {
    const parsedMs = Date.parse(rawTimestamp.trim());
    if (Number.isFinite(parsedMs) && parsedMs > 0) {
      ms = parsedMs;
    }
  }
  const isoUtc = new Date(ms).toISOString();
  const epochSeconds = Number((ms / 1000).toFixed(3));
  return { isoUtc, epochSeconds };
}

function normalizeConfidence(
  raw: unknown
): 'high' | 'medium' | 'low' | undefined {
  if (typeof raw !== 'string') return undefined;
  const lowered = raw.trim().toLowerCase();
  if (lowered === 'high' || lowered === 'medium' || lowered === 'low') {
    return lowered;
  }
  return undefined;
}

function buildSlugTag(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 48);
}

function deduplicateTags(rawTags: ReadonlyArray<string | undefined>): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of rawTags) {
    if (!raw) continue;
    const slug = buildSlugTag(raw);
    if (slug && !seen.has(slug)) {
      seen.add(slug);
      out.push(slug);
    }
  }
  return out;
}

function resolveOptionalTargetIndex(rawIndex?: string | null): string | undefined {
  if (rawIndex === undefined || rawIndex === null) return undefined;
  const trimmed = rawIndex.trim();
  if (!trimmed) return undefined;
  if (!SAFE_INDEX_PATTERN.test(trimmed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_INDEX',
      400,
      'Splunk target index must use lowercase letters, digits, underscores, or hyphens (1–80 chars).'
    );
  }
  return trimmed;
}

function resolveSourceName(rawSource?: string | null): string {
  const trimmed = (rawSource ?? '').trim();
  if (!trimmed) return 'sovaeye';
  if (!SAFE_SOURCE_PATTERN.test(trimmed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_SOURCE',
      400,
      'Splunk source must be 1–128 characters using letters, numbers, dots, underscores, colons, slashes, or hyphens.'
    );
  }
  return trimmed;
}

function resolveOptionalHostOverride(rawHost?: string | null): string | undefined {
  if (rawHost === undefined || rawHost === null) return undefined;
  const trimmed = rawHost.trim();
  if (!trimmed) return undefined;
  if (!SAFE_HOST_PATTERN.test(trimmed)) {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_HOST_OVERRIDE',
      400,
      'Splunk host override must be 1–253 safe hostname characters.'
    );
  }
  return trimmed;
}

/**
 * Normalizes a verified SoVaEye `NormalizedEventEnvelope` into a canonical structured
 * Splunk event JSON payload and Splunk HEC envelope, enforcing prototype-pollution
 * defenses, recursive secret redaction, bounded payload size, and honest producer mapping.
 */
export function normalizeSoVaEyeEventForSplunk(
  envelope: NormalizedEventEnvelope,
  options: SplunkNormalizationOptions = {}
): SplunkNormalizedOutput {
  if (!envelope || typeof envelope !== 'object') {
    throw new SplunkIntegrationError(
      'SPLUNK_INVALID_ENVELOPE',
      400,
      'Event envelope is required for Splunk normalization.'
    );
  }

  // Fail closed on unknown/invalid CIM profile before normalizing
  const resolvedCimProfile = resolveCimMappingProfile(options.cimMappingProfile);

  const eventType = String(envelope.eventType ?? '').trim();
  if (!isVerifiedSplunkEvent(eventType)) {
    throw new SplunkIntegrationError(
      'SPLUNK_UNVERIFIED_EVENT',
      400,
      `Event type "${eventType}" is not a verified SoVaEye Splunk event.`
    );
  }

  const knownSecrets = options.knownSecretsToScrub ?? [];
  const state: SanitizeState = {
    nodeCount: 0,
    ancestors: new WeakSet<object>(),
    knownSecrets,
  };

  const safeData = sanitizeUnknown(envelope.data ?? {}, 0, state) as Record<
    string,
    unknown
  >;
  const safeMeta = sanitizeUnknown(envelope.metadata ?? {}, 0, state) as Record<
    string,
    unknown
  >;

  const { isoUtc, epochSeconds } = normalizeEventTimestamp(
    envelope.eventTimestamp
  );

  const rawSeverity = envelope.severity ?? safeData.severity ?? 'info';
  const severity = normalizeSplunkSeverity(rawSeverity);
  const severityRank = SPLUNK_SEVERITY_RANK[severity];

  const eventId =
    asNonEmptyString(envelope.eventId, knownSecrets, 128) ?? 'evt_unknown';
  const correlationId = asNonEmptyString(
    safeMeta.correlationId,
    knownSecrets,
    128
  );
  const integrationId = asNonEmptyString(
    options.integrationId ?? safeMeta.integrationId,
    knownSecrets,
    128
  );
  const deliveryId = asNonEmptyString(options.deliveryId, knownSecrets, 128);
  const idempotencyKey = asNonEmptyString(
    options.idempotencyKey,
    knownSecrets,
    128
  );

  let assessmentId: string | undefined;
  let findingId: string | undefined;
  let ruleId: string | undefined;
  let target: string | undefined;
  let asset: SplunkNormalizedAsset | undefined;
  let category: string;
  let title: string;
  let description: string | undefined;
  let evidence: Record<string, unknown> | string | undefined;
  let remediation: string | undefined;
  let sourceModule: string;
  let confidence: 'high' | 'medium' | 'low' | undefined;
  let tags: string[];
  let details: Record<string, unknown> | undefined;

  switch (eventType as SplunkEventType) {
    case 'finding.created':
    case 'finding.severity_changed': {
      assessmentId = asNonEmptyString(safeData.assessmentId, knownSecrets, 128);
      findingId = asNonEmptyString(safeData.findingId, knownSecrets, 128);
      const findingFingerprint = asNonEmptyString(
        safeData.fingerprint,
        knownSecrets,
        160
      );
      const targetInfo = sanitizeUrlForEvent(safeData.targetUrl, knownSecrets);
      const affectedInfo = sanitizeUrlForEvent(
        safeData.affectedUrl,
        knownSecrets
      );
      target = targetInfo.url ?? affectedInfo.url;
      const assetHost = affectedInfo.host ?? targetInfo.host;
      if (assetHost || affectedInfo.url || targetInfo.url) {
        asset = {
          ...(assetHost ? { host: assetHost } : {}),
          ...(affectedInfo.url || targetInfo.url
            ? { url: affectedInfo.url ?? targetInfo.url }
            : {}),
          platform: 'web_api',
        };
      }
      category =
        asNonEmptyString(safeData.category, knownSecrets, 120) ?? 'General';
      title =
        asNonEmptyString(safeData.title, knownSecrets, MAX_TITLE_LENGTH) ??
        'Security Finding Detected';
      const extractedDesc = extractSafeFindingDescription(safeData);
      description = extractedDesc
        ? scrubString(extractedDesc, knownSecrets, 2048)
        : undefined;
      remediation = asNonEmptyString(safeData.remediation, knownSecrets, 2048);
      sourceModule =
        asNonEmptyString(safeData.scannerName, knownSecrets, 120) ??
        asNonEmptyString(safeMeta.source, knownSecrets, 120) ??
        'AssessmentLifecycleManager';

      const verifiedMeta = extractVerifiedFindingMetadata(
        safeData,
        findingFingerprint
      );
      ruleId = deriveStableFindingRuleId({
        explicitRuleId: safeData.ruleId ?? safeData.rule_id,
        moduleId: safeData.module_id,
        scannerName: safeData.scannerName,
        checkId: findingId,
        fingerprint: findingFingerprint,
      });
      confidence =
        normalizeConfidence(safeData.confidence) ?? verifiedMeta.confidence;

      const maxPayloadBytes = Math.min(
        SPLUNK_MAX_PAYLOAD_BYTES,
        Math.max(1_024, options.maxPayloadBytes ?? SPLUNK_MAX_PAYLOAD_BYTES)
      );

      if (
        typeof safeData.evidence === 'string' &&
        safeData.evidence.trim().length > 0
      ) {
        evidence = scrubString(safeData.evidence, knownSecrets, 2048);
      } else if (isPlainObject(safeData.evidence)) {
        const rawEvidenceBytes = Buffer.byteLength(
          JSON.stringify(safeData.evidence),
          'utf8'
        );
        if (rawEvidenceBytes > maxPayloadBytes) {
          throw new SplunkIntegrationError(
            'SPLUNK_PAYLOAD_TOO_LARGE',
            400,
            `Splunk event evidence payload (${rawEvidenceBytes} bytes) exceeds maximum allowed size (${maxPayloadBytes} bytes).`
          );
        }
        const boundedEvidence = sanitizeBoundedFindingEvidence(safeData.evidence);
        if (boundedEvidence) {
          evidence = boundedEvidence;
        }
      }
      if (evidence === undefined && (affectedInfo.url || findingFingerprint)) {
        evidence = {
          ...(affectedInfo.url ? { affected_url: affectedInfo.url } : {}),
          ...(findingFingerprint ? { fingerprint: findingFingerprint } : {}),
        };
      }

      const prevSeverity =
        typeof safeData.previousSeverity === 'string'
          ? normalizeSplunkSeverity(safeData.previousSeverity)
          : undefined;
      details = {
        ...(findingFingerprint ? { finding_fingerprint: findingFingerprint } : {}),
        ...(prevSeverity ? { previous_severity: prevSeverity } : {}),
        ...(verifiedMeta.cvssScore !== undefined
          ? { cvss_score: verifiedMeta.cvssScore }
          : {}),
        ...(verifiedMeta.cvssVector
          ? { cvss_vector: verifiedMeta.cvssVector }
          : {}),
        ...(verifiedMeta.cweIds && verifiedMeta.cweIds.length > 0
          ? { cwe_ids: [...verifiedMeta.cweIds] }
          : {}),
        ...(verifiedMeta.owaspCategories &&
        verifiedMeta.owaspCategories.length > 0
          ? { owasp_categories: [...verifiedMeta.owaspCategories] }
          : {}),
        ...(verifiedMeta.detectedAt
          ? { detected_at: verifiedMeta.detectedAt }
          : {}),
        ...(verifiedMeta.moduleVersion
          ? { module_version: verifiedMeta.moduleVersion }
          : {}),
      };
      if (Object.keys(details).length === 0) details = undefined;

      tags = deduplicateTags([
        'sovaeye',
        'security_finding',
        eventType === 'finding.severity_changed'
          ? 'severity_changed'
          : 'finding_created',
        category,
        ...(Array.isArray(safeData.tags)
          ? safeData.tags.filter((t): t is string => typeof t === 'string')
          : []),
      ]);
      break;
    }

    case 'assessment.completed':
    case 'assessment.failed': {
      assessmentId = asNonEmptyString(safeData.assessmentId, knownSecrets, 128);
      const targetInfo = sanitizeUrlForEvent(safeData.targetUrl, knownSecrets);
      target = targetInfo.url;
      if (targetInfo.host || targetInfo.url) {
        asset = {
          ...(targetInfo.host ? { host: targetInfo.host } : {}),
          ...(targetInfo.url ? { url: targetInfo.url } : {}),
          platform: 'web_api',
        };
      }
      category = 'assessment';
      sourceModule =
        asNonEmptyString(safeMeta.source, knownSecrets, 120) ??
        'AssessmentLifecycleManager';

      if (eventType === 'assessment.completed') {
        const findingsCount =
          typeof safeData.findingsCount === 'number'
            ? safeData.findingsCount
            : 0;
        const profile =
          asNonEmptyString(safeData.profile, knownSecrets, 64) ?? 'standard';
        title = targetInfo.host
          ? `Security Assessment Completed for ${targetInfo.host}`
          : 'Security Assessment Completed';
        description = `Completed ${profile} assessment with ${findingsCount} finding(s).`;
        details = {
          profile,
          ...(typeof safeData.durationMs === 'number'
            ? { duration_ms: safeData.durationMs }
            : {}),
          findings_count: findingsCount,
          ...(isPlainObject(safeData.severityCounts)
            ? { severity_counts: safeData.severityCounts }
            : {}),
          ...(typeof safeData.scannersExecutedCount === 'number'
            ? { scanners_executed_count: safeData.scannersExecutedCount }
            : {}),
          ...(typeof safeData.scannersFailedCount === 'number'
            ? { scanners_failed_count: safeData.scannersFailedCount }
            : {}),
          ...(typeof safeData.completedAt === 'string'
            ? { completed_at: safeData.completedAt }
            : {}),
          ...(typeof safeData.findingEventsProduced === 'number'
            ? { finding_events_produced: safeData.findingEventsProduced }
            : {}),
          ...(typeof safeData.findingEventsTruncated === 'number'
            ? { finding_events_truncated: safeData.findingEventsTruncated }
            : {}),
          ...(typeof safeData.findingEventsComplete === 'boolean'
            ? { finding_events_complete: safeData.findingEventsComplete }
            : {}),
          ...(typeof safeData.maxFindingEventsLimit === 'number'
            ? { max_finding_events_limit: safeData.maxFindingEventsLimit }
            : {}),
        };
        tags = deduplicateTags(['sovaeye', 'assessment', 'completed', profile]);
      } else {
        const errCode =
          asNonEmptyString(safeData.errorCode, knownSecrets, 64) ??
          'ASSESSMENT_FAILED';
        title = targetInfo.host
          ? `Security Assessment Failed for ${targetInfo.host}`
          : 'Security Assessment Failed';
        description = asNonEmptyString(
          safeData.errorMessage,
          knownSecrets,
          1024
        );
        details = {
          ...(typeof safeData.profile === 'string'
            ? { profile: safeData.profile }
            : {}),
          ...(typeof safeData.durationMs === 'number'
            ? { duration_ms: safeData.durationMs }
            : {}),
          error_code: errCode,
          ...(typeof safeData.timedOut === 'boolean'
            ? { timed_out: safeData.timedOut }
            : {}),
        };
        tags = deduplicateTags([
          'sovaeye',
          'assessment',
          'failed',
          safeData.timedOut === true ? 'timeout' : undefined,
        ]);
      }
      break;
    }

    case 'infrastructure.assessment_completed': {
      assessmentId = asNonEmptyString(safeData.runId, knownSecrets, 128);
      const profileId = asNonEmptyString(safeData.profileId, knownSecrets, 128);
      const profileName = asNonEmptyString(
        safeData.profileName,
        knownSecrets,
        160
      );
      const targetHost = sanitizeInfrastructureTargetHost(safeData.targetHost);
      const assetId = sanitizeInfrastructureAssetId(
        safeData.assetId,
        profileName
      );
      const adapterId = asNonEmptyString(safeData.adapterId, knownSecrets, 120);
      const platformFamily = sanitizeInfrastructurePlatformFamily(
        safeData.platformFamily
      );
      const vendor = sanitizeInfrastructureVendor(safeData.vendor);
      const port = sanitizeNetworkPort(safeData.port);

      // Never treat operator-defined profileName as target hostname or asset.host.
      target = targetHost ?? profileId;
      asset = {
        ...(targetHost ? { host: targetHost } : {}),
        ...(assetId ? { asset_id: assetId } : {}),
        ...(profileId ? { profile_id: profileId } : {}),
        ...(profileName ? { profile_name: profileName } : {}),
        ...(adapterId ? { adapter_id: adapterId } : {}),
        platform: 'infrastructure',
        ...(platformFamily ? { platform_family: platformFamily } : {}),
        ...(vendor ? { vendor } : {}),
        ...(port !== undefined ? { port } : {}),
      };
      category = 'infrastructure';
      sourceModule =
        asNonEmptyString(safeMeta.source, knownSecrets, 120) ??
        'InfrastructureAdapterManager';
      const displayTarget = targetHost ?? profileName;
      title = displayTarget
        ? `Infrastructure Assessment Completed for ${displayTarget}`
        : 'Infrastructure Assessment Completed';
      const findingsCount =
        typeof safeData.findingsCount === 'number' ? safeData.findingsCount : 0;
      const evidenceCount =
        typeof safeData.evidenceCount === 'number' ? safeData.evidenceCount : 0;
      description = `Infrastructure collection completed with ${evidenceCount} evidence item(s) and ${findingsCount} finding(s).`;
      details = {
        ...(profileName ? { profile_name: profileName } : {}),
        ...(platformFamily ? { platform_family: platformFamily } : {}),
        ...(vendor ? { vendor } : {}),
        ...(port !== undefined ? { port } : {}),
        ...(typeof safeData.operation === 'string'
          ? { operation: safeData.operation }
          : {}),
        ...(typeof safeData.status === 'string'
          ? { status: safeData.status }
          : {}),
        evidence_count: evidenceCount,
        findings_count: findingsCount,
        ...(isPlainObject(safeData.severityCounts)
          ? { severity_counts: safeData.severityCounts }
          : {}),
        ...(typeof safeData.completedAt === 'string'
          ? { completed_at: safeData.completedAt }
          : {}),
      };
      tags = deduplicateTags([
        'sovaeye',
        'infrastructure',
        'completed',
        adapterId,
        platformFamily,
      ]);
      break;
    }

    case 'delivery.dead_lettered': {
      const failedDeliveryId = asNonEmptyString(
        safeData.deliveryId,
        knownSecrets,
        128
      );
      const destRef = asNonEmptyString(
        safeData.destinationRef,
        knownSecrets,
        256
      );
      const destInfo = sanitizeUrlForEvent(destRef, knownSecrets);
      target = destRef;
      if (destInfo.host || destRef) {
        asset = {
          ...(destInfo.host ? { host: destInfo.host } : {}),
          ...(destRef ? { url: destRef } : {}),
          platform: 'webhook_delivery',
        };
      }
      category = 'delivery';
      sourceModule =
        asNonEmptyString(safeMeta.source, knownSecrets, 120) ??
        'DeliveryWorker';
      const failureCat =
        asNonEmptyString(safeData.failureCategory, knownSecrets, 64) ??
        'unknown_error';
      title = `Outbound Delivery Dead-Lettered (${failureCat})`;
      description = asNonEmptyString(
        safeData.errorMessage,
        knownSecrets,
        1024
      );
      details = {
        ...(failedDeliveryId ? { failed_delivery_id: failedDeliveryId } : {}),
        ...(typeof safeData.providerType === 'string'
          ? { provider_type: safeData.providerType }
          : {}),
        ...(typeof safeData.originalEventType === 'string'
          ? { original_event_type: safeData.originalEventType }
          : {}),
        ...(typeof safeData.attemptCount === 'number'
          ? { attempt_count: safeData.attemptCount }
          : {}),
        ...(typeof safeData.maxAttempts === 'number'
          ? { max_attempts: safeData.maxAttempts }
          : {}),
        failure_category: failureCat,
        ...(typeof safeData.httpStatus === 'number'
          ? { http_status: safeData.httpStatus }
          : {}),
      };
      tags = deduplicateTags([
        'sovaeye',
        'delivery',
        'dead_letter',
        failureCat,
      ]);
      break;
    }
  }

  const normalizedEvent: SplunkNormalizedEvent = {
    event_id: eventId,
    event_type: eventType,
    event_time: isoUtc,
    event_version: SPLUNK_EVENT_SCHEMA_VERSION,
    product: 'SoVaEye',
    ...(integrationId ? { integration_id: integrationId } : {}),
    ...(deliveryId ? { delivery_id: deliveryId } : {}),
    ...(idempotencyKey ? { idempotency_key: idempotencyKey } : {}),
    ...(correlationId ? { correlation_id: correlationId } : {}),
    ...(assessmentId ? { assessment_id: assessmentId } : {}),
    ...(findingId ? { finding_id: findingId } : {}),
    ...(ruleId ? { rule_id: ruleId } : {}),
    ...(target ? { target } : {}),
    ...(asset ? { asset } : {}),
    severity,
    severity_rank: severityRank,
    category,
    title: title.slice(0, MAX_TITLE_LENGTH),
    ...(description ? { description } : {}),
    ...(evidence !== undefined ? { evidence } : {}),
    ...(remediation ? { remediation } : {}),
    source_module: sourceModule,
    ...(confidence ? { confidence } : {}),
    tags,
    ...(details ? { details } : {}),
  };

  const finalEvent: SplunkNormalizedEvent =
    resolvedCimProfile === 'canonical_only'
      ? normalizedEvent
      : mapCanonicalEvent(normalizedEvent, resolvedCimProfile, {
          knownSecretsToScrub: knownSecrets,
        }).event;

  const targetIndex = resolveOptionalTargetIndex(options.targetIndex);
  const source = resolveSourceName(options.defaultSource);
  const host = resolveOptionalHostOverride(options.hostOverride);
  const sourcetype = getDefaultSourcetypeForEvent(eventType);

  const hecEnvelope: SplunkHecEnvelope = {
    time: epochSeconds,
    ...(host ? { host } : {}),
    source,
    sourcetype,
    ...(targetIndex ? { index: targetIndex } : {}),
    event: finalEvent,
  };

  const payloadJson = JSON.stringify(hecEnvelope);
  const payloadBytes = Buffer.byteLength(payloadJson, 'utf8');
  const maxBytes = Math.min(
    SPLUNK_MAX_PAYLOAD_BYTES,
    Math.max(1_024, options.maxPayloadBytes ?? SPLUNK_MAX_PAYLOAD_BYTES)
  );

  if (payloadBytes > maxBytes) {
    throw new SplunkIntegrationError(
      'SPLUNK_PAYLOAD_TOO_LARGE',
      400,
      `Normalized Splunk HEC payload (${payloadBytes} bytes) exceeds maximum allowed size (${maxBytes} bytes).`
    );
  }

  return {
    event: finalEvent,
    hecEnvelope,
    payloadJson,
    payloadBytes,
  };
}
