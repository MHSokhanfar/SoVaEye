import { isIP } from 'node:net';
import { redactSecretString } from '../infrastructure/credentialManager.ts';
import type {
  InfrastructureConnectionProfile,
  InfrastructureExecutionResult,
  InfrastructureOperation,
  PlatformFamilyId,
} from '../infrastructure/types.ts';
import {
  redactSecretsInString,
  redactUrlSecrets,
} from '../scanners/modules/specSafety.ts';

export const FINDING_DESCRIPTION_MAX_LENGTH = 2_048;
export const FINDING_REMEDIATION_MAX_LENGTH = 2_048;
export const FINDING_EVIDENCE_MAX_BYTES = 2_048;
export const FINDING_EVIDENCE_MAX_DEPTH = 4;
export const FINDING_EVIDENCE_MAX_KEYS_PER_OBJECT = 20;
export const FINDING_EVIDENCE_MAX_ARRAY_ITEMS = 12;
export const FINDING_EVIDENCE_MAX_NODES = 64;
export const FINDING_EVIDENCE_MAX_STRING_LENGTH = 256;

const PROTOTYPE_POLLUTION_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

const SENSITIVE_FIELD_NAME_PATTERN =
  /(pass(word|phrase|code)?|secret|token|hec[_-]?token|splunk[_-]?token|api[_-]?key|apikey|auth(orization)?|credential|private[_-]?key|bearer|cookie|session[_-]?id|client[_-]?secret|signing[_-]?key|webhook[_-]?secret|access[_-]?key|refresh[_-]?token|x-api-key|set-cookie)/i;

const VALID_PLATFORM_FAMILIES = new Set<PlatformFamilyId>([
  'windows',
  'linux',
  'vmware',
  'network_devices',
  'containers_orchestration',
  'cloud_platforms',
  'storage_backup',
  'identity_infrastructure',
  'security_products',
]);

/**
 * Matches explicit stable rule identifiers (e.g. `security_headers:HDR-005`,
 * `CIS-LINUX-5.2.4`, `win.rdp.nla`, `METH-001`).
 */
const SAFE_EXPLICIT_RULE_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._:/-]{1,127}$/;

/**
 * Matches authoritative immutable SoVaEye scanner module IDs
 * (e.g. `security_headers`, `http_methods_security`, `tls_certificate_security`).
 */
const SAFE_SCANNER_MODULE_ID_PATTERN = /^[a-z0-9][a-z0-9_-]{1,63}$/;

/**
 * Matches verified static scanner check codes emitted across all 19 Web & API
 * scanners (e.g. `HDR-005`, `METH-001`, `API-SEC-003`, `EXP-KEY-001`, `TLS-001B`,
 * `SECTXT-004B`, `DNS-INSUFFICIENT`, `WS-TLS-001`, `GRAPHQL-SEC-012`).
 * Intentionally excludes ad-hoc instance IDs (`finding_0`, lowercase slugs, UUIDs,
 * random hashes, and free-form text).
 */
const VERIFIED_SCANNER_CHECK_CODE_PATTERN =
  /^[A-Z][A-Z0-9]{1,11}(?:-[A-Z0-9]{1,16}){1,3}$/;

const CVSS_VECTOR_PATTERN =
  /^CVSS:(?:3\.[01]|4\.0)\/[A-Za-z0-9:/._-]{10,120}$/;

const CWE_ID_PATTERN = /^CWE-\d{1,5}$/;

const MODULE_VERSION_PATTERN = /^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$/;

const SAFE_ASSET_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,127}$/;

const SAFE_HOSTNAME_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

const SAFE_VENDOR_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9 ._+&/-]{0,63}$/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function scrubText(raw: string, maxLength: number): string {
  const scrubbed = redactSecretsInString(redactSecretString(raw));
  if (scrubbed.length <= maxLength) {
    return scrubbed;
  }
  return `${scrubbed.slice(0, Math.max(1, maxLength - 14))}...[truncated]`;
}

/**
 * Safely extracts a finding description with verified precedence:
 * 1. Prefer a non-empty trimmed `summary` (the canonical NormalizedAssessmentFinding field).
 * 2. Fall back to a non-empty trimmed `description` ONLY when `summary` is absent/blank.
 * 3. Apply secret redaction and bounded length.
 * 4. Return `undefined` when neither is populated (never fabricate text or emit `""`).
 */
export function extractSafeFindingDescription(
  finding: Record<string, unknown>
): string | undefined {
  const rawSummary =
    typeof finding.summary === 'string' ? finding.summary.trim() : '';
  if (rawSummary.length > 0) {
    const cleaned = scrubText(rawSummary, FINDING_DESCRIPTION_MAX_LENGTH).trim();
    return cleaned.length > 0 ? cleaned : undefined;
  }

  const rawDescription =
    typeof finding.description === 'string' ? finding.description.trim() : '';
  if (rawDescription.length > 0) {
    const cleaned = scrubText(
      rawDescription,
      FINDING_DESCRIPTION_MAX_LENGTH
    ).trim();
    return cleaned.length > 0 ? cleaned : undefined;
  }

  return undefined;
}

/**
 * Derives a stable, immutable scanner rule identifier (`rule_id`) ONLY when backed
 * by trustworthy metadata:
 * 1. Explicit `rule_id` or `ruleId` (never identical to instance `fingerprint`).
 * 2. Deterministic `<module_id>:<check_code>` ONLY when BOTH an immutable scanner
 *    module identifier (`module_id` or non-'unknown' `scanner_name`) AND a verified
 *    static scanner check code (`id`, e.g. `HDR-005`, `METH-001`, `API-SEC-003`) exist.
 *
 * Returns `undefined` when no trustworthy rule source exists. Never falls back to
 * `fingerprint`, mutable titles/descriptions, or fabricated CVE/CWE identifiers.
 */
export function deriveStableFindingRuleId(params: {
  readonly explicitRuleId?: unknown;
  readonly moduleId?: unknown;
  readonly scannerName?: unknown;
  readonly checkId?: unknown;
  readonly fingerprint?: unknown;
}): string | undefined {
  const fingerprint =
    typeof params.fingerprint === 'string' ? params.fingerprint.trim() : '';

  if (typeof params.explicitRuleId === 'string') {
    const trimmed = params.explicitRuleId.trim();
    if (
      trimmed.length > 0 &&
      trimmed !== fingerprint &&
      SAFE_EXPLICIT_RULE_ID_PATTERN.test(trimmed)
    ) {
      return trimmed;
    }
  }

  const rawModule =
    typeof params.moduleId === 'string' && params.moduleId.trim().length > 0
      ? params.moduleId.trim()
      : typeof params.scannerName === 'string'
        ? params.scannerName.trim()
        : '';
  const rawCheckId =
    typeof params.checkId === 'string' ? params.checkId.trim() : '';

  if (
    rawModule.length > 0 &&
    rawModule !== 'unknown' &&
    SAFE_SCANNER_MODULE_ID_PATTERN.test(rawModule) &&
    rawCheckId.length > 0 &&
    rawCheckId !== fingerprint &&
    VERIFIED_SCANNER_CHECK_CODE_PATTERN.test(rawCheckId)
  ) {
    return `${rawModule}:${rawCheckId}`;
  }

  return undefined;
}

interface EvidenceWalkState {
  nodes: number;
  truncated: boolean;
  ancestors: WeakSet<object>;
}

function sanitizeEvidenceValue(
  value: unknown,
  depth: number,
  state: EvidenceWalkState
): unknown {
  if (state.nodes >= FINDING_EVIDENCE_MAX_NODES) {
    state.truncated = true;
    return undefined;
  }
  if (depth > FINDING_EVIDENCE_MAX_DEPTH) {
    state.truncated = true;
    return '[TRUNCATED_DEPTH]';
  }
  if (value === null) {
    state.nodes += 1;
    return null;
  }

  const t = typeof value;
  if (t === 'boolean') {
    state.nodes += 1;
    return value;
  }
  if (t === 'number') {
    if (!Number.isFinite(value)) return undefined;
    state.nodes += 1;
    return value;
  }
  if (t === 'string') {
    state.nodes += 1;
    const raw = value as string;
    const urlCleaned = /^(?:https?|wss?):\/\//i.test(raw.trim())
      ? redactUrlSecrets(raw.trim())
      : raw;
    return scrubText(urlCleaned, FINDING_EVIDENCE_MAX_STRING_LENGTH);
  }
  if (t === 'undefined' || t === 'function' || t === 'symbol' || t === 'bigint') {
    return undefined;
  }

  if (Array.isArray(value)) {
    if (state.ancestors.has(value)) {
      state.truncated = true;
      return '[CIRCULAR_OMITTED]';
    }
    state.nodes += 1;
    state.ancestors.add(value);
    try {
      const out: unknown[] = [];
      const limit = Math.min(value.length, FINDING_EVIDENCE_MAX_ARRAY_ITEMS);
      if (value.length > limit) {
        state.truncated = true;
      }
      for (let i = 0; i < limit; i++) {
        if (state.nodes >= FINDING_EVIDENCE_MAX_NODES) {
          state.truncated = true;
          break;
        }
        const sanitized = sanitizeEvidenceValue(value[i], depth + 1, state);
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
    return undefined;
  }

  if (state.ancestors.has(value)) {
    state.truncated = true;
    return '[CIRCULAR_OMITTED]';
  }

  state.nodes += 1;
  state.ancestors.add(value);
  try {
    const out: Record<string, unknown> = Object.create(null);
    const keys = Object.keys(value);
    let kept = 0;
    for (const key of keys) {
      if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
        continue;
      }
      if (kept >= FINDING_EVIDENCE_MAX_KEYS_PER_OBJECT) {
        state.truncated = true;
        break;
      }
      if (state.nodes >= FINDING_EVIDENCE_MAX_NODES) {
        state.truncated = true;
        break;
      }
      if (SENSITIVE_FIELD_NAME_PATTERN.test(key)) {
        out[key] = '[REDACTED]';
        state.nodes += 1;
        kept += 1;
        continue;
      }
      const sanitized = sanitizeEvidenceValue(value[key], depth + 1, state);
      if (sanitized !== undefined) {
        out[key] = sanitized;
        kept += 1;
      }
    }
    return { ...out };
  } finally {
    state.ancestors.delete(value);
  }
}

/**
 * Recursively sanitizes and bounds finding evidence before it enters the
 * operational event pipeline:
 * - Redacts sensitive key names (passwords, tokens, authorization headers, cookies, keys)
 * - Scrubs secrets/URL credentials from all strings
 * - Strips prototype-pollution keys
 * - Enforces depth, key, array, node, string-length, and hard UTF-8 byte limits
 * - Returns `undefined` when evidence is empty or absent
 */
export function sanitizeBoundedFindingEvidence(
  rawEvidence: unknown,
  maxBytes = FINDING_EVIDENCE_MAX_BYTES
): Record<string, unknown> | undefined {
  if (!isPlainObject(rawEvidence)) {
    return undefined;
  }

  const state: EvidenceWalkState = {
    nodes: 0,
    truncated: false,
    ancestors: new WeakSet<object>(),
  };

  const sanitized = sanitizeEvidenceValue(rawEvidence, 0, state);
  if (!isPlainObject(sanitized) || Object.keys(sanitized).length === 0) {
    return undefined;
  }

  const result: Record<string, unknown> = { ...sanitized };
  if (state.truncated) {
    result._truncated = true;
  }

  const boundedMaxBytes = Math.max(256, maxBytes);
  if (Buffer.byteLength(JSON.stringify(result), 'utf8') <= boundedMaxBytes) {
    return result;
  }

  // Deterministically shed trailing keys until strictly within byte ceiling
  const trimmed: Record<string, unknown> = {};
  for (const key of Object.keys(result)) {
    if (key === '_truncated') continue;
    const candidate = { ...trimmed, [key]: result[key], _truncated: true };
    if (Buffer.byteLength(JSON.stringify(candidate), 'utf8') <= boundedMaxBytes) {
      trimmed[key] = result[key];
    } else {
      break;
    }
  }
  trimmed._truncated = true;
  return trimmed;
}

export interface VerifiedFindingMetadata {
  readonly ruleId?: string;
  readonly cvssScore?: number;
  readonly cvssVector?: string;
  readonly cweIds?: readonly string[];
  readonly owaspCategories?: readonly string[];
  readonly confidence?: 'high' | 'medium' | 'low';
  readonly evidence?: Record<string, unknown>;
  readonly detectedAt?: string;
  readonly moduleVersion?: string;
}

/**
 * Extracts strictly verified, allowlisted security metadata from a finding record.
 * Never fabricates CVEs, never derives CVSS from severity, and never infers CWEs
 * from titles or descriptions. Omitted fields remain absent (`undefined`).
 */
export function extractVerifiedFindingMetadata(
  finding: Record<string, unknown>,
  fingerprint?: string
): VerifiedFindingMetadata {
  const out: {
    ruleId?: string;
    cvssScore?: number;
    cvssVector?: string;
    cweIds?: string[];
    owaspCategories?: string[];
    confidence?: 'high' | 'medium' | 'low';
    evidence?: Record<string, unknown>;
    detectedAt?: string;
    moduleVersion?: string;
  } = {};

  const ruleId = deriveStableFindingRuleId({
    explicitRuleId: finding.rule_id ?? finding.ruleId,
    moduleId: finding.module_id,
    scannerName: finding.scanner_name ?? finding.scannerName,
    checkId: finding.id ?? finding.findingId,
    fingerprint: fingerprint ?? finding.fingerprint,
  });
  if (ruleId) {
    out.ruleId = ruleId;
  }

  const rawCvss = finding.cvss_score ?? finding.cvssScore;
  if (
    typeof rawCvss === 'number' &&
    Number.isFinite(rawCvss) &&
    rawCvss >= 0 &&
    rawCvss <= 10
  ) {
    out.cvssScore = Number(rawCvss.toFixed(1));
  }

  const rawVector = finding.cvss_vector ?? finding.cvssVector;
  if (typeof rawVector === 'string') {
    const trimmed = rawVector.trim();
    if (CVSS_VECTOR_PATTERN.test(trimmed)) {
      out.cvssVector = trimmed;
    }
  }

  const rawCwes = finding.cwe_ids ?? finding.cweIds;
  if (Array.isArray(rawCwes)) {
    const validCwes: string[] = [];
    const seen = new Set<string>();
    for (const item of rawCwes) {
      if (typeof item !== 'string') continue;
      const normalized = item.trim().toUpperCase();
      if (CWE_ID_PATTERN.test(normalized) && !seen.has(normalized)) {
        seen.add(normalized);
        validCwes.push(normalized);
        if (validCwes.length >= 16) break;
      }
    }
    if (validCwes.length > 0) {
      out.cweIds = validCwes;
    }
  }

  const rawOwasp = finding.owasp_categories ?? finding.owaspCategories;
  if (Array.isArray(rawOwasp)) {
    const validOwasp: string[] = [];
    const seen = new Set<string>();
    for (const item of rawOwasp) {
      if (typeof item !== 'string') continue;
      const cleaned = scrubText(item.trim(), 120).trim();
      if (cleaned.length > 0 && !seen.has(cleaned)) {
        seen.add(cleaned);
        validOwasp.push(cleaned);
        if (validOwasp.length >= 12) break;
      }
    }
    if (validOwasp.length > 0) {
      out.owaspCategories = validOwasp;
    }
  }

  if (typeof finding.confidence === 'string') {
    const lowered = finding.confidence.trim().toLowerCase();
    if (lowered === 'high' || lowered === 'medium' || lowered === 'low') {
      out.confidence = lowered;
    }
  }

  const sanitizedEvidence = sanitizeBoundedFindingEvidence(finding.evidence);
  if (sanitizedEvidence) {
    out.evidence = sanitizedEvidence;
  }

  const rawDetectedAt = finding.detected_at ?? finding.detectedAt;
  if (typeof rawDetectedAt === 'string' && rawDetectedAt.trim().length > 0) {
    const parsedMs = Date.parse(rawDetectedAt.trim());
    if (Number.isFinite(parsedMs) && parsedMs > 0) {
      out.detectedAt = new Date(parsedMs).toISOString();
    }
  }

  const rawModuleVersion = finding.module_version ?? finding.moduleVersion;
  if (typeof rawModuleVersion === 'string') {
    const trimmed = rawModuleVersion.trim();
    if (MODULE_VERSION_PATTERN.test(trimmed)) {
      out.moduleVersion = trimmed;
    }
  }

  return out;
}

/**
 * Builds the canonical operational event `data` object for `finding.created`
 * and `finding.severity_changed`, omitting unavailable optional fields cleanly.
 */
export function buildFindingEventData(params: {
  readonly assessmentId: string;
  readonly findingId: string;
  readonly fingerprint: string;
  readonly severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  readonly previousSeverity?: string;
  readonly safeTargetUrl: string;
  readonly finding: Record<string, unknown>;
}): Record<string, unknown> {
  const { finding } = params;
  const description = extractSafeFindingDescription(finding);
  const rawRemediation =
    typeof finding.remediation === 'string' ? finding.remediation.trim() : '';
  const remediation =
    rawRemediation.length > 0
      ? scrubText(rawRemediation, FINDING_REMEDIATION_MAX_LENGTH)
      : undefined;
  const meta = extractVerifiedFindingMetadata(finding, params.fingerprint);

  const rawAffectedUrl =
    typeof finding.affected_url === 'string' && finding.affected_url.trim().length > 0
      ? finding.affected_url.trim()
      : params.safeTargetUrl;
  const safeAffectedUrl = /^(?:https?|wss?):\/\//i.test(rawAffectedUrl)
    ? redactUrlSecrets(rawAffectedUrl)
    : scrubText(rawAffectedUrl, 512);

  return {
    assessmentId: params.assessmentId,
    findingId: params.findingId,
    fingerprint: params.fingerprint,
    ...(meta.ruleId ? { ruleId: meta.ruleId } : {}),
    title: scrubText(String(finding.title ?? 'Untitled finding'), 240),
    severity: params.severity,
    ...(params.previousSeverity ? { previousSeverity: params.previousSeverity } : {}),
    category: scrubText(String(finding.category ?? 'General'), 120),
    scannerName: scrubText(
      String(finding.scanner_name ?? finding.module_id ?? 'unknown'),
      120
    ),
    affectedUrl: safeAffectedUrl,
    targetUrl: params.safeTargetUrl,
    ...(description ? { description } : {}),
    ...(remediation ? { remediation } : {}),
    ...(meta.confidence ? { confidence: meta.confidence } : {}),
    ...(meta.evidence ? { evidence: meta.evidence } : {}),
    ...(meta.cvssScore !== undefined ? { cvssScore: meta.cvssScore } : {}),
    ...(meta.cvssVector ? { cvssVector: meta.cvssVector } : {}),
    ...(meta.cweIds ? { cweIds: [...meta.cweIds] } : {}),
    ...(meta.owaspCategories ? { owaspCategories: [...meta.owaspCategories] } : {}),
    ...(meta.detectedAt ? { detectedAt: meta.detectedAt } : {}),
    ...(meta.moduleVersion ? { moduleVersion: meta.moduleVersion } : {}),
  };
}

/**
 * Validates and sanitizes an infrastructure target host (FQDN, hostname, IPv4,
 * IPv6, or URL whose hostname is extracted with credentials stripped).
 * Rejects operator display labels containing whitespace, control chars, or secrets.
 */
export function sanitizeInfrastructureTargetHost(
  rawHost: unknown
): string | undefined {
  if (typeof rawHost !== 'string') return undefined;
  const trimmed = rawHost.trim();
  if (!trimmed || trimmed.length > 512) return undefined;

  let candidate = trimmed;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    try {
      const parsed = new URL(candidate);
      candidate = parsed.hostname;
    } catch {
      return undefined;
    }
  } else {
    // Strip optional host:port for IPv4/hostname (not bare IPv6)
    const bracketIpv6 = /^\[([0-9a-fA-F:.]+)\](?::\d{1,5})?$/.exec(candidate);
    if (bracketIpv6) {
      candidate = bracketIpv6[1]!;
    } else if (!candidate.includes('::') && /^[^:\s]+:\d{1,5}$/.test(candidate)) {
      candidate = candidate.slice(0, candidate.lastIndexOf(':'));
    }
  }

  candidate = candidate.trim().toLowerCase();
  if (!candidate || candidate.length > 253) return undefined;
  if (/[\s/@\\?#'"]/.test(candidate)) return undefined;

  // Accept valid IPv4/IPv6 literals or RFC-compliant hostnames
  if (isIP(candidate) !== 0) {
    return candidate;
  }
  if (SAFE_HOSTNAME_PATTERN.test(candidate)) {
    return candidate;
  }
  return undefined;
}

/**
 * Validates a genuine infrastructure asset identifier.
 * Rejects empty strings, whitespace/operator-prose labels, or invalid characters.
 */
export function sanitizeInfrastructureAssetId(
  rawAssetId: unknown,
  profileDisplayName?: unknown
): string | undefined {
  if (typeof rawAssetId !== 'string') return undefined;
  const trimmed = rawAssetId.trim();
  if (!trimmed || !SAFE_ASSET_ID_PATTERN.test(trimmed)) return undefined;
  // Guard against mistakenly passing an operator prose label as an asset ID
  if (
    typeof profileDisplayName === 'string' &&
    profileDisplayName.trim().length > 0 &&
    trimmed === profileDisplayName.trim() &&
    !trimmed.startsWith('asset_')
  ) {
    return undefined;
  }
  return trimmed;
}

export function sanitizeInfrastructurePlatformFamily(
  rawPlatformFamily: unknown
): PlatformFamilyId | undefined {
  if (typeof rawPlatformFamily !== 'string') return undefined;
  const lowered = rawPlatformFamily.trim().toLowerCase() as PlatformFamilyId;
  return VALID_PLATFORM_FAMILIES.has(lowered) ? lowered : undefined;
}

export function sanitizeInfrastructureVendor(
  rawVendor: unknown
): string | undefined {
  if (typeof rawVendor !== 'string') return undefined;
  const trimmed = scrubText(rawVendor.trim(), 64).trim();
  if (!trimmed || !SAFE_VENDOR_PATTERN.test(trimmed)) return undefined;
  return trimmed;
}

export function sanitizeNetworkPort(rawPort: unknown): number | undefined {
  if (typeof rawPort !== 'number') return undefined;
  if (!Number.isInteger(rawPort) || rawPort < 1 || rawPort > 65_535) {
    return undefined;
  }
  return rawPort;
}

/**
 * Builds the canonical `infrastructure.assessment_completed` operational event `data`
 * payload from verified profile and execution result metadata:
 * - Preserves `profileName` strictly as profile metadata (never as `targetHost` or `assetId`)
 * - Emits verified `targetHost`, `assetId`, `platformFamily`, `vendor`, and `port` only when valid
 * - Excludes credentials, `credentialRefId`, `adapterConfig`, SSH host keys, and TLS settings
 */
export function buildInfrastructureAssessmentCompletedData(params: {
  readonly runId: string;
  readonly profile: Pick<
    InfrastructureConnectionProfile,
    'id' | 'displayName' | 'adapterId' | 'targetHost' | 'platformFamily' | 'vendor' | 'port'
  >;
  readonly result: Pick<
    InfrastructureExecutionResult,
    'assetId' | 'status' | 'evidence' | 'findings' | 'completedAt'
  >;
  readonly operation: InfrastructureOperation | string;
  readonly severityCounts: Record<string, number>;
}): Record<string, unknown> {
  const { runId, profile, result, operation, severityCounts } = params;
  const targetHost = sanitizeInfrastructureTargetHost(profile.targetHost);
  const assetId = sanitizeInfrastructureAssetId(result.assetId, profile.displayName);
  const platformFamily = sanitizeInfrastructurePlatformFamily(profile.platformFamily);
  const vendor = sanitizeInfrastructureVendor(profile.vendor);
  const port = sanitizeNetworkPort(profile.port);
  const profileName =
    typeof profile.displayName === 'string' && profile.displayName.trim().length > 0
      ? scrubText(profile.displayName.trim(), 160)
      : undefined;

  return {
    runId,
    profileId: profile.id,
    ...(profileName ? { profileName } : {}),
    ...(targetHost ? { targetHost } : {}),
    ...(assetId ? { assetId } : {}),
    adapterId: profile.adapterId,
    ...(platformFamily ? { platformFamily } : {}),
    ...(vendor ? { vendor } : {}),
    ...(port !== undefined ? { port } : {}),
    operation,
    status: result.status,
    evidenceCount: result.evidence.length,
    findingsCount: result.findings.length,
    severityCounts,
    completedAt: result.completedAt,
  };
}
