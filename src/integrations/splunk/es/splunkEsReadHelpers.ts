import { scrubSplunkSecrets } from '../splunkSecurity.ts';
import { SplunkIntegrationError } from '../types.ts';
import {
  validateSplunkEsInvestigationId,
  validateSplunkEsNotableId,
} from './splunkEsSecurity.ts';
import {
  SplunkEsError,
  type SplunkEsAdapterId,
  type SplunkEsCapabilityName,
  type SplunkEsIntegrationRecord,
  type SplunkEsOperationalReadMeta,
  type SplunkEsSortDirection,
  type SplunkEsVersionFamily,
} from './types.ts';

export const SPLUNK_ES_MAX_TIME_WINDOW_DAYS = 30;
export const SPLUNK_ES_MAX_TIME_WINDOW_MS =
  SPLUNK_ES_MAX_TIME_WINDOW_DAYS * 24 * 60 * 60 * 1000;
export const SPLUNK_ES_DEFAULT_EARLIEST = '-24h';
export const SPLUNK_ES_DEFAULT_LATEST = 'now';
export const SPLUNK_ES_DEFAULT_PAGE_SIZE = 25;
export const SPLUNK_ES_MAX_PAGE_SIZE = 100;
export const SPLUNK_ES_MAX_OFFSET = 10_000;

const ALLOWED_URGENCY_VALUES = new Set([
  'informational',
  'low',
  'medium',
  'high',
  'critical',
]);

const SAFE_FILTER_TOKEN_REGEX = /^[A-Za-z0-9._:@-]{1,64}$/;
const RELATIVE_TIME_SPEC_REGEX = /^-(\d{1,4})(s|m|h|d|w)$/i;
const ISO_UTC_TIME_SPEC_REGEX =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;

const FORBIDDEN_ATTRIBUTE_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

export interface VerifiedOperationalPosture {
  readonly record: SplunkEsIntegrationRecord;
  readonly adapter: SplunkEsAdapterId;
  readonly cloudRestrictionsApplied: boolean;
}

/**
 * Enforces fail-closed integration posture prior to any Stage E3-D2 operational read:
 * 1. Integration must exist and be enabled.
 * 2. Connection test must have verified a concrete ES 7.x or ES 8.x adapter (never `discovery_only` or `unknown`).
 * 3. Detected version family must match the requested workflow (`es_7x` vs `es_8x`).
 * 4. Detected capability status must not be `unsupported`, `requires_permission`, or `deferred`.
 */
export function assertOperationalIntegrationPosture(
  record: SplunkEsIntegrationRecord | null,
  integrationId: string,
  requiredFamily: 'es_7x' | 'es_8x',
  requiredCapability: SplunkEsCapabilityName
): VerifiedOperationalPosture {
  if (!record) {
    throw new SplunkEsError(
      'SPLUNK_ES_INTEGRATION_NOT_FOUND',
      404,
      `Splunk ES integration "${integrationId}" was not found.`,
      { category: 'not_found' }
    );
  }

  if (!record.enabled) {
    throw new SplunkEsError(
      'SPLUNK_ES_INTEGRATION_DISABLED',
      409,
      `Splunk ES integration "${record.id}" is disabled; operational retrieval is blocked.`,
      { category: 'endpoint_blocked' }
    );
  }

  if (
    !record.detectedAdapter ||
    record.detectedAdapter === 'discovery_only' ||
    record.detectedVersionFamily === 'unknown'
  ) {
    throw new SplunkEsError(
      'SPLUNK_ES_CAPABILITY_UNVERIFIED',
      409,
      'Splunk ES version and capabilities have not been verified (or integration is in discovery-only mode); run a connection test before operational retrieval.',
      { category: 'endpoint_blocked' }
    );
  }

  if (record.detectedVersionFamily !== requiredFamily) {
    const expectedLabel =
      requiredFamily === 'es_7x'
        ? 'Splunk ES 7.x (legacy notable workflow)'
        : 'Splunk ES 8.x (Mission Control workflow)';
    const actualLabel =
      record.detectedVersionFamily === 'es_7x'
        ? 'Splunk ES 7.x'
        : 'Splunk ES 8.x';
    throw new SplunkEsError(
      'SPLUNK_ES_VERSION_FAMILY_MISMATCH',
      422,
      `Requested operation requires ${expectedLabel}, but integration "${record.id}" was verified as ${actualLabel}.`,
      { category: 'invalid_request' }
    );
  }

  const capEntry = record.detectedCapabilities.find(
    (c) => c.capability === requiredCapability
  );
  if (capEntry) {
    if (capEntry.status === 'unsupported') {
      throw new SplunkEsError(
        'SPLUNK_ES_CAPABILITY_UNSUPPORTED',
        422,
        `Capability "${requiredCapability}" is unsupported on Splunk ES integration "${record.id}".`,
        { category: 'endpoint_blocked' }
      );
    }
    if (capEntry.status === 'requires_permission') {
      throw new SplunkEsError(
        'SPLUNK_ES_REMOTE_PERMISSION_REQUIRED',
        403,
        `Configured Splunk ES service account lacks required remote permissions for "${requiredCapability}".`,
        { category: 'permission_denied' }
      );
    }
    if (capEntry.status === 'deferred') {
      throw new SplunkEsError(
        'SPLUNK_ES_CAPABILITY_DEFERRED',
        403,
        `Capability "${requiredCapability}" is deferred and not enabled for execution.`,
        { category: 'endpoint_blocked' }
      );
    }
  }

  const cloudRestrictionsApplied =
    record.detectedAdapter === 'es7_cloud_restricted' ||
    record.detectedAdapter === 'es8_cloud_restricted' ||
    record.detectedDeploymentType === 'cloud';

  return {
    record,
    adapter: record.detectedAdapter,
    cloudRestrictionsApplied,
  };
}

function parseTimeSpecToEpochMs(raw: string, nowMs: number): number | null {
  if (raw.toLowerCase() === 'now') {
    return nowMs;
  }
  const relMatch = RELATIVE_TIME_SPEC_REGEX.exec(raw);
  if (relMatch) {
    const qty = Number(relMatch[1]);
    const unit = relMatch[2].toLowerCase();
    if (!Number.isFinite(qty) || qty <= 0) return null;
    const multipliers: Record<string, number> = {
      s: 1_000,
      m: 60_000,
      h: 3_600_000,
      d: 86_400_000,
      w: 7 * 86_400_000,
    };
    const delta = qty * (multipliers[unit] ?? 0);
    if (delta <= 0) return null;
    return nowMs - delta;
  }
  if (ISO_UTC_TIME_SPEC_REGEX.test(raw)) {
    const parsed = Date.parse(raw);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

/**
 * Validates and bounds `earliest` and `latest` time specs to <= 30 days.
 * Rejects unbounded all-time specs (`0`, `all`), oversized ranges (`-90d`, `-1y`),
 * inverted ranges (`earliest >= latest`), and unsafe SPL/injection syntax.
 */
export function validateAndBoundTimeRange(
  rawEarliest?: string,
  rawLatest?: string,
  nowMs = Date.now()
): { readonly earliest: string; readonly latest: string } {
  const earliest =
    rawEarliest !== undefined && rawEarliest.trim().length > 0
      ? rawEarliest.trim()
      : SPLUNK_ES_DEFAULT_EARLIEST;
  const latest =
    rawLatest !== undefined && rawLatest.trim().length > 0
      ? rawLatest.trim()
      : SPLUNK_ES_DEFAULT_LATEST;

  if (earliest.length > 40 || latest.length > 40) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_TIME_RANGE',
      400,
      'Time range parameter exceeds maximum allowed length.',
      { category: 'invalid_request' }
    );
  }

  const earliestMs = parseTimeSpecToEpochMs(earliest, nowMs);
  if (earliestMs === null) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_TIME_RANGE',
      400,
      'Parameter "earliest" must be a bounded relative offset (e.g., -24h, -7d) or ISO-8601 UTC timestamp.',
      { category: 'invalid_request' }
    );
  }

  const latestMs = parseTimeSpecToEpochMs(latest, nowMs);
  if (latestMs === null) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_TIME_RANGE',
      400,
      'Parameter "latest" must be "now", a bounded relative offset, or an ISO-8601 UTC timestamp.',
      { category: 'invalid_request' }
    );
  }

  const spanMs = latestMs - earliestMs;
  if (spanMs <= 0) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_TIME_RANGE',
      400,
      'Time range is invalid: "earliest" must be strictly earlier than "latest".',
      { category: 'invalid_request' }
    );
  }

  if (spanMs > SPLUNK_ES_MAX_TIME_WINDOW_MS) {
    throw new SplunkEsError(
      'SPLUNK_ES_TIME_RANGE_EXCEEDED',
      400,
      `Time range exceeds maximum allowed bounded window of ${SPLUNK_ES_MAX_TIME_WINDOW_DAYS} days.`,
      { category: 'invalid_request' }
    );
  }

  return { earliest, latest };
}

export function validatePaginationParams(
  rawCount?: number,
  rawOffset?: number
): { readonly count: number; readonly offset: number } {
  let count = SPLUNK_ES_DEFAULT_PAGE_SIZE;
  if (rawCount !== undefined) {
    if (
      typeof rawCount !== 'number' ||
      !Number.isInteger(rawCount) ||
      rawCount < 1 ||
      rawCount > SPLUNK_ES_MAX_PAGE_SIZE
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_INVALID_PAGINATION',
        400,
        `Parameter "count" must be an integer between 1 and ${SPLUNK_ES_MAX_PAGE_SIZE}.`,
        { category: 'invalid_request' }
      );
    }
    count = rawCount;
  }

  let offset = 0;
  if (rawOffset !== undefined) {
    if (
      typeof rawOffset !== 'number' ||
      !Number.isInteger(rawOffset) ||
      rawOffset < 0 ||
      rawOffset > SPLUNK_ES_MAX_OFFSET
    ) {
      throw new SplunkEsError(
        'SPLUNK_ES_INVALID_PAGINATION',
        400,
        `Parameter "offset" must be an integer between 0 and ${SPLUNK_ES_MAX_OFFSET}.`,
        { category: 'invalid_request' }
      );
    }
    offset = rawOffset;
  }

  return { count, offset };
}

export function validateOptionalFilterToken(
  rawValue: string | undefined,
  fieldName: string
): string | undefined {
  if (rawValue === undefined || rawValue.trim().length === 0) {
    return undefined;
  }
  const trimmed = rawValue.trim();
  if (!SAFE_FILTER_TOKEN_REGEX.test(trimmed)) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_FILTER',
      400,
      `Filter parameter "${fieldName}" contains unsupported or prohibited characters.`,
      { category: 'invalid_request' }
    );
  }
  return trimmed;
}

export function validateOptionalUrgencyFilter(
  rawValue: string | undefined
): string | undefined {
  if (rawValue === undefined || rawValue.trim().length === 0) {
    return undefined;
  }
  const normalized = rawValue.trim().toLowerCase();
  if (!ALLOWED_URGENCY_VALUES.has(normalized)) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_FILTER',
      400,
      'Filter parameter "urgency" must be one of: informational, low, medium, high, critical.',
      { category: 'invalid_request' }
    );
  }
  return normalized;
}

export function validateSortDirection(
  rawValue: string | undefined
): SplunkEsSortDirection {
  if (rawValue === undefined || rawValue.trim().length === 0) {
    return 'desc';
  }
  const normalized = rawValue.trim().toLowerCase();
  if (normalized !== 'asc' && normalized !== 'desc') {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_FILTER',
      400,
      'Parameter "sortDir" must be either "asc" or "desc".',
      { category: 'invalid_request' }
    );
  }
  return normalized;
}

export function validateOptionalIdList(
  rawIds: string | undefined,
  kind: 'finding' | 'investigation'
): string | undefined {
  if (rawIds === undefined || rawIds.trim().length === 0) {
    return undefined;
  }
  const parts = rawIds
    .split(',')
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  if (parts.length === 0 || parts.length > 25) {
    throw new SplunkEsError(
      'SPLUNK_ES_INVALID_FILTER',
      400,
      'Parameter "ids" must contain between 1 and 25 valid identifiers.',
      { category: 'invalid_request' }
    );
  }
  const validated: string[] = [];
  for (const part of parts) {
    try {
      validated.push(
        kind === 'finding'
          ? validateSplunkEsNotableId(part, 'findingId')
          : validateSplunkEsInvestigationId(part)
      );
    } catch (err) {
      if (err instanceof SplunkIntegrationError) {
        throw new SplunkEsError(err.code, 400, err.message, {
          category: 'invalid_request',
        });
      }
      throw err;
    }
  }
  return validated.join(',');
}

/**
 * Translates non-2xx HTTP responses from `SplunkEsRestClient` into consistent,
 * secret-free `SplunkEsError` instances without exposing raw remote error bodies.
 */
export function throwOnNonOkRestResponse(
  res: {
    readonly ok: boolean;
    readonly status: number;
    readonly headers: Readonly<Record<string, string>>;
    readonly errorCategory: SplunkEsError['category'] | null;
    readonly errorCode: string | null;
    readonly errorMessage: string | null;
  },
  contextLabel: string
): void {
  if (res.ok) return;

  const retryAfterHeader = res.headers['retry-after'];
  const retryAfterNum =
    retryAfterHeader && /^\d{1,5}$/.test(retryAfterHeader)
      ? Math.max(1, Math.min(300, Number(retryAfterHeader)))
      : null;

  if (res.status === 401) {
    throw new SplunkEsError(
      'SPLUNK_ES_AUTH_FAILED',
      502,
      `Splunk ES rejected credentials while performing ${contextLabel} (remote HTTP 401).`,
      { category: 'authentication_failed', remoteHttpStatus: 401 }
    );
  }
  if (res.status === 403) {
    throw new SplunkEsError(
      'SPLUNK_ES_REMOTE_PERMISSION_REQUIRED',
      403,
      `Splunk ES service account lacks required remote permissions for ${contextLabel} (remote HTTP 403).`,
      { category: 'permission_denied', remoteHttpStatus: 403 }
    );
  }
  if (res.status === 404) {
    throw new SplunkEsError(
      'SPLUNK_ES_RESOURCE_NOT_FOUND',
      404,
      `Requested Splunk ES resource or endpoint was not found during ${contextLabel} (remote HTTP 404).`,
      { category: 'not_found', remoteHttpStatus: 404 }
    );
  }
  if (res.status === 405) {
    throw new SplunkEsError(
      'SPLUNK_ES_METHOD_NOT_ALLOWED',
      422,
      `Target Splunk ES endpoint does not support this read operation during ${contextLabel} (remote HTTP 405).`,
      { category: 'method_not_allowed', remoteHttpStatus: 405 }
    );
  }
  if (res.status === 429) {
    throw new SplunkEsError(
      'SPLUNK_ES_REMOTE_RATE_LIMITED',
      429,
      `Splunk ES rate-limited the request during ${contextLabel} (remote HTTP 429).`,
      {
        category: 'rate_limited',
        remoteHttpStatus: 429,
        retryAfterSeconds: retryAfterNum ?? 15,
      }
    );
  }
  if (res.status === 400) {
    throw new SplunkEsError(
      'SPLUNK_ES_REMOTE_BAD_REQUEST',
      502,
      `Splunk ES rejected the request parameters during ${contextLabel} (remote HTTP 400).`,
      { category: 'invalid_request', remoteHttpStatus: 400 }
    );
  }

  throw new SplunkEsError(
    res.errorCode ?? `SPLUNK_ES_HTTP_${res.status}`,
    502,
    res.errorMessage ?? `Splunk ES returned unexpected HTTP ${res.status} during ${contextLabel}.`,
    {
      category: res.errorCategory ?? 'remote_unavailable',
      remoteHttpStatus: res.status,
    }
  );
}

export function pickSafeString(
  source: Record<string, unknown>,
  keys: readonly string[],
  maxLength = 512
): string | null {
  for (const key of keys) {
    const val = source[key];
    if (typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed.length > 0) {
        return scrubSplunkSecrets(trimmed).slice(0, maxLength);
      }
    } else if (typeof val === 'number' && Number.isFinite(val)) {
      return String(val);
    } else if (Array.isArray(val) && val.length > 0) {
      const firstStr = val.find(
        (item) => typeof item === 'string' && item.trim().length > 0
      );
      if (typeof firstStr === 'string') {
        return scrubSplunkSecrets(firstStr.trim()).slice(0, maxLength);
      }
    }
  }
  return null;
}

export function pickSafeBoolean(
  source: Record<string, unknown>,
  key: string,
  defaultValue = false
): boolean {
  const val = source[key];
  if (typeof val === 'boolean') return val;
  if (typeof val === 'number') return val !== 0;
  if (typeof val === 'string') {
    const norm = val.trim().toLowerCase();
    if (norm === 'true' || norm === '1' || norm === 'yes') return true;
    if (norm === 'false' || norm === '0' || norm === 'no') return false;
  }
  return defaultValue;
}

export function pickSafeStringArray(
  source: Record<string, unknown>,
  keys: readonly string[],
  maxItems = 50,
  maxItemLen = 128
): readonly string[] {
  for (const key of keys) {
    const val = source[key];
    if (Array.isArray(val)) {
      const out: string[] = [];
      for (const item of val) {
        if (out.length >= maxItems) break;
        if (typeof item === 'string' && item.trim().length > 0) {
          out.push(scrubSplunkSecrets(item.trim()).slice(0, maxItemLen));
        }
      }
      return Object.freeze(out);
    }
    if (typeof val === 'string' && val.trim().length > 0) {
      const out = val
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0)
        .slice(0, maxItems)
        .map((s) => scrubSplunkSecrets(s).slice(0, maxItemLen));
      return Object.freeze(out);
    }
  }
  return Object.freeze([]);
}

/**
 * Extracts bounded primitive additional attributes from a remote Splunk ES object,
 * stripping excluded keys, secret patterns, and prototype-pollution keys.
 */
export function extractBoundedPrimitiveAttributes(
  source: Record<string, unknown>,
  excludedKeys: ReadonlySet<string>,
  maxEntries = 30
): Readonly<Record<string, string | number | boolean | null>> {
  const out: Record<string, string | number | boolean | null> = Object.create(null);
  let count = 0;

  for (const [rawKey, rawVal] of Object.entries(source)) {
    if (count >= maxEntries) break;
    if (
      FORBIDDEN_ATTRIBUTE_KEYS.has(rawKey) ||
      excludedKeys.has(rawKey) ||
      rawKey.startsWith('_raw') ||
      /token|secret|password|authorization|session_?key|cookie/i.test(rawKey)
    ) {
      continue;
    }
    if (rawVal === null) {
      out[rawKey] = null;
      count += 1;
    } else if (typeof rawVal === 'boolean') {
      out[rawKey] = rawVal;
      count += 1;
    } else if (typeof rawVal === 'number' && Number.isFinite(rawVal)) {
      out[rawKey] = rawVal;
      count += 1;
    } else if (typeof rawVal === 'string') {
      out[rawKey] = scrubSplunkSecrets(rawVal.trim()).slice(0, 256);
      count += 1;
    }
  }

  return Object.freeze({ ...out });
}

export function buildOperationalReadMeta(params: {
  readonly posture: VerifiedOperationalPosture;
  readonly startedAtMs: number;
  readonly limitations?: readonly string[];
}): SplunkEsOperationalReadMeta {
  const { posture, startedAtMs } = params;
  const limitations = [...(params.limitations ?? [])];
  if (posture.cloudRestrictionsApplied) {
    limitations.push(
      'Splunk Cloud deployment restrictions apply; management REST availability depends on tenant IP allowlist, bearer token scope, and ACS configuration.'
    );
  }
  return {
    integrationId: posture.record.id,
    adapter: posture.adapter,
    versionFamily: posture.record.detectedVersionFamily,
    deploymentType: posture.record.detectedDeploymentType,
    cloudRestrictionsApplied: posture.cloudRestrictionsApplied,
    readOnly: true,
    retrievedAt: new Date().toISOString(),
    latencyMs: Math.max(0, Date.now() - startedAtMs),
    limitations: Object.freeze(Array.from(new Set(limitations))),
  };
}

export type { SplunkEsVersionFamily };
