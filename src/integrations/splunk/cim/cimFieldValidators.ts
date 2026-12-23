import { redactSecretString } from '../../../infrastructure/credentialManager.ts';
import {
  FINDING_EVIDENCE_MAX_BYTES,
  sanitizeBoundedFindingEvidence,
} from '../../../ops/eventProducerHelpers.ts';
import { redactSecretsInString } from '../../../scanners/modules/specSafety.ts';
import {
  CimMappingError,
  type CimAlertsSeverity,
} from './types.ts';

export const CIM_MAX_SIGNATURE_LENGTH = 240;
export const CIM_MAX_SIGNATURE_ID_LENGTH = 128;
export const CIM_MAX_DESCRIPTION_LENGTH = 2_048;
export const CIM_MAX_TAGS = 16;
export const CIM_MAX_TAG_LENGTH = 48;
export const CIM_MAX_CWE_IDS = 16;
export const CIM_MAX_OWASP_CATEGORIES = 12;
export const CIM_MAX_OWASP_LENGTH = 120;

const PROTOTYPE_POLLUTION_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

/**
 * Valid explicit or `<module_id>:<check_code>` rule identifier pattern.
 * Must NEVER match a 64-hex SHA-256 fingerprint or contain whitespace/control chars.
 */
const SAFE_CIM_SIGNATURE_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._:/-]{1,127}$/;
const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/i;

const SAFE_CIM_TAG_PATTERN = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const CWE_ID_PATTERN = /^CWE-\d{1,5}$/;
const CVSS_VECTOR_PATTERN =
  /^CVSS:(?:3\.[01]|4\.0)\/[A-Za-z0-9:/._-]{10,120}$/;
const MODULE_VERSION_PATTERN = /^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$/;

/**
 * Explicit, documented mapping from canonical SoVaEye severities to Splunk CIM 5.x
 * Alerts severity vocabulary. Unknown or non-string values are rejected (omitted),
 * never silently coerced.
 */
export const CANONICAL_TO_CIM_ALERTS_SEVERITY: Readonly<
  Record<string, CimAlertsSeverity>
> = Object.freeze({
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
  informational: 'informational',
  info: 'informational',
});

/**
 * Approved mapping from verified SoVaEye scanner categories (19/19 Web & API
 * Security Scanners) to normalized, controlled CIM Alerts category tokens.
 *
 * Arbitrary free-form text (including `'General'`, `'Test'`, or unknown labels)
 * is intentionally NOT mapped so CIM `category` never carries unvetted prose.
 */
export const APPROVED_SOVAEYE_TO_CIM_CATEGORY: Readonly<Record<string, string>> =
  Object.freeze({
    'api security': 'api_security',
    'authentication and authorization': 'authentication_authorization',
    'command injection': 'command_injection',
    'cookie security': 'session_cookie_security',
    'cors security': 'cors_misconfiguration',
    'cross-site scripting (xss)': 'cross_site_scripting',
    'dns security': 'dns_security',
    'file inclusion and path traversal': 'file_inclusion_path_traversal',
    'file upload security': 'file_upload_security',
    graphql: 'graphql_security',
    'http methods': 'http_methods_misconfiguration',
    'http methods security': 'http_methods_misconfiguration',
    'http security headers': 'http_security_headers',
    'security headers': 'http_security_headers',
    'jwt security': 'jwt_security',
    'security disclosure posture': 'security_disclosure_posture',
    'sensitive information exposure': 'sensitive_information_exposure',
    'sql injection': 'sql_injection',
    ssrf: 'ssrf',
    'tls security': 'tls_cryptography',
    websocket: 'websocket_security',
  });

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Recursively verifies that an object graph contains no prototype-pollution keys
 * (`__proto__`, `constructor`, `prototype`) and no circular references.
 * Throws `CimMappingError('SPLUNK_CIM_PROTOTYPE_POLLUTION', 400, ...)` on violation.
 */
export function assertNoPrototypePollution(
  value: unknown,
  maxDepth = 10,
  depth = 0,
  ancestors = new WeakSet<object>()
): void {
  if (value === null || typeof value !== 'object') return;
  if (depth > maxDepth) {
    throw new CimMappingError(
      'SPLUNK_CIM_PAYLOAD_TOO_DEEP',
      400,
      `Input event exceeds maximum safe nesting depth (${maxDepth}) for CIM mapping.`
    );
  }
  if (ancestors.has(value)) {
    throw new CimMappingError(
      'SPLUNK_CIM_PAYLOAD_CIRCULAR',
      400,
      'Input event must not contain circular references.'
    );
  }
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      for (const item of value) {
        assertNoPrototypePollution(item, maxDepth, depth + 1, ancestors);
      }
      return;
    }
    for (const key of Object.keys(value as Record<string, unknown>)) {
      if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
        throw new CimMappingError(
          'SPLUNK_CIM_PROTOTYPE_POLLUTION',
          400,
          `Prohibited prototype-pollution key "${key}" rejected during CIM mapping.`
        );
      }
      assertNoPrototypePollution(
        (value as Record<string, unknown>)[key],
        maxDepth,
        depth + 1,
        ancestors
      );
    }
  } finally {
    ancestors.delete(value);
  }
}

/**
 * Strips ASCII control characters (preserving safe single-line or space-normalized
 * whitespace), applies defense-in-depth secret redaction, and enforces a strict
 * character length cap.
 */
export function sanitizeCimString(
  raw: unknown,
  options: {
    readonly maxLength: number;
    readonly knownSecrets?: readonly string[];
    readonly allowNewlines?: boolean;
  }
): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const controlPattern = options.allowNewlines
    ? /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g
    : /[\u0000-\u001F\u007F]/g;
  const cleaned = raw.replace(controlPattern, ' ').trim();
  if (!cleaned) return undefined;

  const knownSecrets = options.knownSecrets ?? [];
  const redacted = redactSecretsInString(
    redactSecretString(cleaned, knownSecrets)
  ).trim();
  if (!redacted) return undefined;

  if (redacted.length <= options.maxLength) {
    return redacted;
  }
  const sliceLen = Math.max(1, options.maxLength - 14);
  return `${redacted.slice(0, sliceLen)}...[truncated]`;
}

/**
 * Validates CIM `signature` strictly from a non-empty canonical finding title.
 */
export function validateCimSignature(
  rawTitle: unknown,
  knownSecrets: readonly string[] = []
): string | undefined {
  return sanitizeCimString(rawTitle, {
    maxLength: CIM_MAX_SIGNATURE_LENGTH,
    knownSecrets,
    allowNewlines: false,
  });
}

/**
 * Validates CIM `signature_id` strictly from verified stable scanner `rule_id`.
 * NEVER accepts an instance `fingerprint` or a raw 64-char SHA-256 hash.
 */
export function validateCimSignatureId(
  rawRuleId: unknown,
  fingerprint?: unknown
): string | undefined {
  if (typeof rawRuleId !== 'string') return undefined;
  const trimmed = rawRuleId.trim();
  if (!trimmed || trimmed.length > CIM_MAX_SIGNATURE_ID_LENGTH) {
    return undefined;
  }
  const cleanFingerprint =
    typeof fingerprint === 'string' ? fingerprint.trim() : '';
  if (cleanFingerprint && trimmed === cleanFingerprint) {
    return undefined;
  }
  if (SHA256_HEX_PATTERN.test(trimmed)) {
    return undefined;
  }
  if (!SAFE_CIM_SIGNATURE_ID_PATTERN.test(trimmed)) {
    return undefined;
  }
  return trimmed;
}

/**
 * Validates CIM `description` from the canonical sanitized description.
 * Returns `undefined` when missing or blank (never fabricates placeholder text).
 */
export function validateCimDescription(
  rawDescription: unknown,
  knownSecrets: readonly string[] = []
): string | undefined {
  return sanitizeCimString(rawDescription, {
    maxLength: CIM_MAX_DESCRIPTION_LENGTH,
    knownSecrets,
    allowNewlines: true,
  });
}

/**
 * Maps canonical SoVaEye severity to Splunk CIM Alerts severity strictly via
 * the documented allowlist. Invalid or non-string values return `undefined`.
 */
export function mapCanonicalSeverityToCimAlerts(
  rawSeverity: unknown
): CimAlertsSeverity | undefined {
  if (typeof rawSeverity !== 'string') return undefined;
  const lowered = rawSeverity.trim().toLowerCase();
  if (!lowered) return undefined;
  return CANONICAL_TO_CIM_ALERTS_SEVERITY[lowered];
}

/**
 * Validates a CIM ISO-8601 UTC timestamp string. Rejects malformed or non-positive
 * dates without silent fallback to `Date.now()`.
 */
export function validateCimTimestamp(rawTimestamp: unknown): string | undefined {
  if (typeof rawTimestamp !== 'string') return undefined;
  const trimmed = rawTimestamp.trim();
  if (!trimmed) return undefined;
  const parsedMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedMs) || parsedMs <= 0) {
    return undefined;
  }
  return new Date(parsedMs).toISOString();
}

/**
 * Maps canonical SoVaEye finding category to an approved CIM Alerts category
 * token. Arbitrary or unapproved free-form text returns `undefined`.
 */
export function validateCimAlertsCategory(
  rawCategory: unknown
): string | undefined {
  if (typeof rawCategory !== 'string') return undefined;
  const lowered = rawCategory.trim().toLowerCase().replace(/\s+/g, ' ');
  if (!lowered) return undefined;
  return APPROVED_SOVAEYE_TO_CIM_CATEGORY[lowered];
}

/**
 * Validates and deduplicates CIM tags with strict syntax, length, and count limits.
 * Never mutates input arrays.
 */
export function validateCimTags(
  rawTags: unknown,
  requiredSemanticTags: readonly string[] = [],
  maxItems = CIM_MAX_TAGS
): readonly string[] | undefined {
  const seen = new Set<string>();
  const out: string[] = [];

  const pushIfValid = (candidate: unknown): void => {
    if (out.length >= maxItems) return;
    if (typeof candidate !== 'string') return;
    const lowered = candidate.trim().toLowerCase();
    if (
      !lowered ||
      lowered.length > CIM_MAX_TAG_LENGTH ||
      !SAFE_CIM_TAG_PATTERN.test(lowered)
    ) {
      return;
    }
    if (!seen.has(lowered)) {
      seen.add(lowered);
      out.push(lowered);
    }
  };

  for (const semanticTag of requiredSemanticTags) {
    pushIfValid(semanticTag);
  }
  if (Array.isArray(rawTags)) {
    for (const item of rawTags) {
      pushIfValid(item);
    }
  }

  return out.length > 0 ? out : undefined;
}

/**
 * Validates verified numeric CVSS score strictly within [0.0, 10.0].
 * Never coerces strings or derives CVSS from severity.
 */
export function validateCimCvssScore(rawScore: unknown): number | undefined {
  if (typeof rawScore !== 'number') return undefined;
  if (!Number.isFinite(rawScore) || rawScore < 0 || rawScore > 10) {
    return undefined;
  }
  return Number(rawScore.toFixed(1));
}

export function validateCimCvssVector(rawVector: unknown): string | undefined {
  if (typeof rawVector !== 'string') return undefined;
  const trimmed = rawVector.trim();
  if (!CVSS_VECTOR_PATTERN.test(trimmed)) return undefined;
  return trimmed;
}

/**
 * Validates verified CWE identifiers (`CWE-<digits>`), deduplicating and enforcing
 * array bounds. Never infers CWE IDs from prose.
 */
export function validateCimCweIds(rawCwes: unknown): readonly string[] | undefined {
  if (!Array.isArray(rawCwes)) return undefined;
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of rawCwes) {
    if (typeof item !== 'string') continue;
    const normalized = item.trim().toUpperCase();
    if (CWE_ID_PATTERN.test(normalized) && !seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
      if (out.length >= CIM_MAX_CWE_IDS) break;
    }
  }
  return out.length > 0 ? out : undefined;
}

export function validateCimOwaspCategories(
  rawCategories: unknown,
  knownSecrets: readonly string[] = []
): readonly string[] | undefined {
  if (!Array.isArray(rawCategories)) return undefined;
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of rawCategories) {
    const cleaned = sanitizeCimString(item, {
      maxLength: CIM_MAX_OWASP_LENGTH,
      knownSecrets,
      allowNewlines: false,
    });
    if (cleaned && !seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
      if (out.length >= CIM_MAX_OWASP_CATEGORIES) break;
    }
  }
  return out.length > 0 ? out : undefined;
}

export function validateCimConfidence(
  rawConfidence: unknown
): 'high' | 'medium' | 'low' | undefined {
  if (typeof rawConfidence !== 'string') return undefined;
  const lowered = rawConfidence.trim().toLowerCase();
  if (lowered === 'high' || lowered === 'medium' || lowered === 'low') {
    return lowered;
  }
  return undefined;
}

export function validateCimModuleVersion(
  rawVersion: unknown
): string | undefined {
  if (typeof rawVersion !== 'string') return undefined;
  const trimmed = rawVersion.trim();
  if (!MODULE_VERSION_PATTERN.test(trimmed)) return undefined;
  return trimmed;
}

/**
 * Preserves Phase E2-1A bounded, secret-scrubbed evidence validation and guards
 * against prototype pollution on structured evidence objects.
 */
export function validateCimEvidence(
  rawEvidence: unknown,
  knownSecrets: readonly string[] = []
): Record<string, unknown> | string | undefined {
  if (typeof rawEvidence === 'string') {
    return sanitizeCimString(rawEvidence, {
      maxLength: FINDING_EVIDENCE_MAX_BYTES,
      knownSecrets,
      allowNewlines: true,
    });
  }
  if (isPlainObject(rawEvidence)) {
    assertNoPrototypePollution(rawEvidence);
    return sanitizeBoundedFindingEvidence(rawEvidence, FINDING_EVIDENCE_MAX_BYTES);
  }
  return undefined;
}

export function validateCimVendorAndProduct(
  rawProduct: unknown
): { readonly vendor: 'SoVaEye'; readonly product: 'SoVaEye' } | undefined {
  if (rawProduct === 'SoVaEye') {
    return { vendor: 'SoVaEye', product: 'SoVaEye' };
  }
  return undefined;
}
